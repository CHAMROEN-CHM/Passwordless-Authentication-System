"""Employees, roles and departments over HTTP: business rules R1-R7, Keycloak sync, failures, audit."""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import event, text

from app import repositories as repo
from app.db.session import build_engine, build_session_factory
from app.db.tenant import set_tenant_context, set_user_context
from app.services import employees as employee_service
from tests.support.api import api_client, bearer
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.seed import SeededCompany, seed_company

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def api(test_database):
    with api_client(test_database.app_settings, keycloak_admin=RecordingKeycloakAdmin()) as (client, app):
        yield SimpleNamespace(client=client, app=app)


@pytest.fixture
def keycloak(api) -> RecordingKeycloakAdmin:
    fake = RecordingKeycloakAdmin()
    api.app.state.keycloak_admin = fake  # fresh recorder for every test
    return fake


@pytest.fixture
def co(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        return seed_company(conn, "co")


def as_(company: SeededCompany, person: str) -> dict[str, str]:
    return bearer(company.employees[person].keycloak_user_id, company)


def audit_events(superuser_engine, company_id, action: str) -> list[dict]:
    with superuser_engine.connect() as su:
        rows = su.execute(
            text(
                "SELECT action, outcome, reason, target_id, details FROM accesshub.audit_events"
                " WHERE company_id = :c AND action = :a ORDER BY occurred_at"
            ),
            {"c": company_id, "a": action},
        ).mappings()
        return [dict(r) for r in rows]


def new_employee(**overrides) -> dict:
    return {
        "email": f"new.{uuid.uuid4().hex[:8]}@co.test",
        "first_name": "New",
        "last_name": "Person",
        **overrides,
    }


# ------------------------------------------------------------------ creating employees


def test_hr_creates_an_employee_with_a_disabled_identity_in_the_company_org(
    api, keycloak, co, superuser_engine
) -> None:
    body = new_employee(job_title="Analyst", department_id=str(co.departments["finance"]))

    response = api.client.post("/api/v1/employees", json=body, headers=as_(co, "hr_manager"))

    assert response.status_code == 201, response.text
    created = response.json()
    assert created["status"] == "invited" and "keycloak_user_id" not in created
    (user_id,) = keycloak.users
    assert keycloak.users[user_id]["enabled"] is False and keycloak.users[user_id]["credentials"] == []
    assert keycloak.users[user_id]["organization"] == co.keycloak_org_id
    with superuser_engine.connect() as su:
        row = su.execute(text("SELECT company_id, keycloak_user_id FROM accesshub.employees WHERE id = :i"),
                         {"i": created["id"]}).one()  # fmt: skip
    assert (row.company_id, row.keycloak_user_id) == (co.id, user_id)
    assert audit_events(superuser_engine, co.id, "employee.created")[-1]["target_id"] == uuid.UUID(
        created["id"]
    )


def test_creation_inserts_only_permitted_columns_and_the_database_supplies_the_rest(
    api, keycloak, co, superuser_engine
) -> None:
    """Migration 0005: the runtime role may insert ONLY these columns. The real ORM statement is captured to
    prove it names none of the protected ones (status, activated_at, offboarded_at, created_at, updated_at)."""
    inserts: list[str] = []

    def capture(conn, cursor, statement, parameters, context, executemany) -> None:  # noqa: ARG001
        if statement.lstrip().upper().startswith("INSERT INTO ACCESSHUB.EMPLOYEES"):
            inserts.append(statement)

    engine = api.app.state.engine.sync_engine
    event.listen(engine, "before_cursor_execute", capture)
    try:
        response = api.client.post("/api/v1/employees", json=new_employee(), headers=as_(co, "hr_manager"))
    finally:
        event.remove(engine, "before_cursor_execute", capture)

    assert response.status_code == 201, response.text
    (statement,) = inserts
    inserted = {c.strip() for c in statement.split("(", 1)[1].split(")", 1)[0].split(",")}
    assert inserted == {
        "id", "company_id", "keycloak_user_id", "email", "first_name", "last_name", "job_title", "department_id"
    }  # fmt: skip
    with superuser_engine.connect() as su:
        row = su.execute(
            text("SELECT status, activated_at, offboarded_at FROM accesshub.employees WHERE id = :i"),
            {"i": response.json()["id"]},
        ).one()
    assert (row.status, row.activated_at, row.offboarded_at) == ("invited", None, None)
    assert response.json()["status"] == "invited"  # read back from the database, not set by the API


def test_existing_email_is_refused_and_nothing_is_stored(api, keycloak, co, superuser_engine) -> None:
    body = new_employee()
    keycloak.taken_emails.add(body["email"])

    response = api.client.post("/api/v1/employees", json=body, headers=as_(co, "hr_manager"))

    assert response.status_code == 409
    with superuser_engine.connect() as su:
        assert (
            su.execute(
                text("SELECT count(*) FROM accesshub.employees WHERE email = :e"), {"e": body["email"]}
            ).scalar()
            == 0
        )


def test_keycloak_outage_leaves_no_employee_and_is_audited_as_failure(
    api, keycloak, co, superuser_engine
) -> None:
    keycloak.fail_on.add("create_user")
    body = new_employee()

    response = api.client.post("/api/v1/employees", json=body, headers=as_(co, "hr_manager"))

    assert response.status_code == 503
    with superuser_engine.connect() as su:
        assert (
            su.execute(
                text("SELECT count(*) FROM accesshub.employees WHERE email = :e"), {"e": body["email"]}
            ).scalar()
            == 0
        )
    failure = audit_events(superuser_engine, co.id, "employee.created")[-1]
    assert (failure["outcome"], failure["reason"]) == ("failure", "keycloak_unavailable")


def test_database_failure_after_keycloak_success_removes_the_new_identity(api, keycloak, co, tenants) -> None:
    # The e-mail exists in ANOTHER company's records (invisible here), so the database refuses the
    # insert after Keycloak already created the user: the user must be deleted again.
    body = new_employee(email=tenants.beta.employees["employee"].email)

    response = api.client.post("/api/v1/employees", json=body, headers=as_(co, "hr_manager"))

    assert response.status_code == 409
    created = [args[0] for op, args in keycloak.calls if op == "create_user"]
    assert created and "delete_user" in keycloak.operations() and not keycloak.users


@pytest.mark.parametrize(
    "extra",
    [
        {"company_id": str(uuid.uuid4())},
        {"status": "active"},
        {"keycloak_user_id": str(uuid.uuid4())},
        {"roles": ["company_admin"]},
    ],
)
def test_mass_assignment_is_rejected(api, keycloak, co, extra) -> None:
    response = api.client.post("/api/v1/employees", json=new_employee(**extra), headers=as_(co, "hr_manager"))
    assert response.status_code == 422
    assert keycloak.calls == []  # rejected before anything happened


def test_email_cannot_be_changed_in_phase_2(api, keycloak, co) -> None:
    target = co.employees["employee"].id
    response = api.client.patch(
        f"/api/v1/employees/{target}", json={"email": "x@co.test"}, headers=as_(co, "hr_manager")
    )
    assert response.status_code == 422


def test_unknown_department_is_rejected(api, keycloak, co) -> None:
    body = new_employee(department_id=str(uuid.uuid4()))
    assert api.client.post("/api/v1/employees", json=body, headers=as_(co, "hr_manager")).status_code == 422


# ------------------------------------------------------------------ updating and lifecycle


def test_name_change_is_synced_to_keycloak_and_audited(api, keycloak, co, superuser_engine) -> None:
    target = co.employees["employee"]

    response = api.client.patch(
        f"/api/v1/employees/{target.id}", json={"first_name": "Renamed"}, headers=as_(co, "hr_manager")
    )

    assert response.status_code == 200 and response.json()["first_name"] == "Renamed"
    assert ("update_user_names", (target.keycloak_user_id,)) in keycloak.calls
    changed = audit_events(superuser_engine, co.id, "employee.updated")[-1]["details"]["changed"]
    assert changed["first_name"]["new"] == "Renamed"


def test_it_suspends_but_cannot_reactivate_hr_reactivates(api, keycloak, co, superuser_engine) -> None:
    target = co.employees["employee"]

    suspended = api.client.post(f"/api/v1/employees/{target.id}/suspend", headers=as_(co, "it_admin"))
    it_reactivate = api.client.post(f"/api/v1/employees/{target.id}/reactivate", headers=as_(co, "it_admin"))
    hr_reactivate = api.client.post(
        f"/api/v1/employees/{target.id}/reactivate", headers=as_(co, "hr_manager")
    )

    assert suspended.status_code == 200 and suspended.json()["status"] == "suspended"
    assert it_reactivate.status_code == 403  # separation of duties
    assert hr_reactivate.status_code == 200 and hr_reactivate.json()["status"] == "active"
    assert keycloak.calls == [
        ("set_user_enabled", (target.keycloak_user_id, False)),
        ("logout_user", (target.keycloak_user_id,)),
        ("set_user_enabled", (target.keycloak_user_id, True)),
    ]


def test_suspended_employee_loses_api_access_immediately(api, keycloak, co) -> None:
    target = co.employees["employee"]
    assert api.client.get("/api/v1/me", headers=as_(co, "employee")).status_code == 200

    api.client.post(f"/api/v1/employees/{target.id}/suspend", headers=as_(co, "hr_manager"))

    assert (
        api.client.get("/api/v1/me", headers=as_(co, "employee")).status_code == 403
    )  # same token, next request


def test_offboarding_revokes_every_role_and_locks_the_identity(api, keycloak, co, superuser_engine) -> None:
    target = co.employees["it_admin"]

    response = api.client.post(f"/api/v1/employees/{target.id}/offboard", headers=as_(co, "company_admin"))

    assert response.status_code == 200 and response.json()["status"] == "offboarded"
    assert response.json()["offboarded_at"] is not None
    roles = api.client.get(f"/api/v1/employees/{target.id}/roles", headers=as_(co, "company_admin")).json()[
        "roles"
    ]
    assert roles == []
    assert {"set_user_enabled", "logout_user"} <= set(keycloak.operations())
    revoked = audit_events(superuser_engine, co.id, "role.revoked")[-1]["details"]
    assert revoked == {"role": "it_admin", "reason": "offboarded"}
    again = api.client.patch(
        f"/api/v1/employees/{target.id}", json={"job_title": "x"}, headers=as_(co, "company_admin")
    )
    assert again.status_code == 409


# ------------------------------------------------------------------ business rules


def test_r1_nobody_changes_their_own_roles(api, keycloak, co, superuser_engine) -> None:
    me = co.employees["company_admin"]
    response = api.client.put(f"/api/v1/employees/{me.id}/roles/it_admin", headers=as_(co, "company_admin"))

    assert response.status_code == 403
    assert audit_events(superuser_engine, co.id, "authz.denied")[-1]["reason"] == "rule_r1_self_role_change"


@pytest.mark.parametrize("action", ["suspend", "offboard"])
def test_r2_nobody_suspends_or_offboards_themselves(api, keycloak, co, action) -> None:
    me = co.employees["hr_manager"]
    assert (
        api.client.post(f"/api/v1/employees/{me.id}/{action}", headers=as_(co, "hr_manager")).status_code
        == 403
    )
    assert keycloak.calls == []


@pytest.mark.parametrize(
    ("method", "suffix", "body"),
    [("post", "/suspend", None), ("post", "/offboard", None), ("patch", "", {"job_title": "Demoted"})],
)
def test_r3_only_company_admins_act_on_company_admins(
    api, keycloak, co, superuser_engine, method, suffix, body
) -> None:
    admin = co.employees["company_admin"]
    kwargs = {"json": body} if body else {}

    response = getattr(api.client, method)(
        f"/api/v1/employees/{admin.id}{suffix}", headers=as_(co, "hr_manager"), **kwargs
    )

    assert response.status_code == 403
    assert (
        audit_events(superuser_engine, co.id, "authz.denied")[-1]["reason"] == "rule_r3_company_admin_target"
    )
    assert keycloak.calls == []


@pytest.mark.anyio
async def test_r4_last_active_company_admin_is_protected(test_database, co) -> None:
    # Through the API, R1-R3 already stop every path to this situation; R4 is defence in depth,
    # so it is exercised directly against the real database.
    engine = build_engine(test_database.app_settings)
    try:
        async with build_session_factory(engine)() as session:
            await set_user_context(session, co.employees["company_admin"].keycloak_user_id)
            await set_tenant_context(session, co.id)
            ctx = SimpleNamespace(
                session=session, conflict=lambda detail: (_ for _ in ()).throw(HTTPException(409, detail))
            )
            last_admin = await repo.get_employee(session, co.id, co.employees["company_admin"].id)
            with pytest.raises(HTTPException) as exc_info:
                await employee_service._keep_one_active_admin(ctx, last_admin, {"company_admin"})
            assert exc_info.value.status_code == 409
    finally:
        await engine.dispose()


def test_r5_roles_only_for_active_employees(api, keycloak, co) -> None:
    invited = co.employees["invited"]
    response = api.client.put(
        f"/api/v1/employees/{invited.id}/roles/it_admin", headers=as_(co, "company_admin")
    )
    assert response.status_code == 409


def test_roles_are_granted_and_revoked_with_audit_and_are_idempotent(
    api, keycloak, co, superuser_engine
) -> None:
    target = co.employees["employee"]
    url = f"/api/v1/employees/{target.id}/roles/hr_manager"

    first = api.client.put(url, headers=as_(co, "company_admin"))
    second = api.client.put(url, headers=as_(co, "company_admin"))
    revoked = api.client.delete(url, headers=as_(co, "company_admin"))

    assert first.json()["roles"] == ["hr_manager"] and second.json()["roles"] == ["hr_manager"]
    assert revoked.json()["roles"] == []
    assert len(audit_events(superuser_engine, co.id, "role.granted")) == 1  # the repeat changed nothing
    assert len(audit_events(superuser_engine, co.id, "role.revoked")) == 1


def test_new_role_takes_effect_on_the_very_next_request(api, keycloak, co) -> None:
    target = co.employees["employee"]
    create = lambda: api.client.post("/api/v1/employees", json=new_employee(), headers=as_(co, "employee"))  # noqa: E731

    assert create().status_code == 403
    api.client.put(f"/api/v1/employees/{target.id}/roles/hr_manager", headers=as_(co, "company_admin"))
    assert create().status_code == 201  # same token: roles are read from the database every time


# ------------------------------------------------------------------ directory, departments, company, me


def test_employees_see_a_directory_of_active_colleagues_hr_sees_everything(api, keycloak, co) -> None:
    directory = api.client.get("/api/v1/employees", headers=as_(co, "employee")).json()
    full = api.client.get("/api/v1/employees", headers=as_(co, "hr_manager")).json()

    assert all("status" not in e for e in directory)
    assert {e["id"] for e in directory} == {str(e.id) for e in co.employees.values() if e.status == "active"}
    assert {e["id"] for e in full} == {str(e.id) for e in co.employees.values()}
    invited = co.employees["invited"].id
    assert api.client.get(f"/api/v1/employees/{invited}", headers=as_(co, "employee")).status_code == 404
    assert api.client.get(f"/api/v1/employees/{invited}", headers=as_(co, "hr_manager")).status_code == 200


def test_departments_lifecycle(api, keycloak, co, superuser_engine) -> None:
    hr = as_(co, "hr_manager")
    created = api.client.post("/api/v1/departments", json={"name": "Legal"}, headers=hr)
    duplicate = api.client.post("/api/v1/departments", json={"name": "legal"}, headers=hr)
    renamed = api.client.patch(
        f"/api/v1/departments/{created.json()['id']}", json={"name": "Legal & Risk"}, headers=hr
    )
    in_use = api.client.delete(f"/api/v1/departments/{co.departments['engineering']}", headers=hr)
    removed = api.client.delete(f"/api/v1/departments/{created.json()['id']}", headers=hr)

    assert (created.status_code, duplicate.status_code, renamed.status_code) == (201, 409, 200)
    assert (in_use.status_code, removed.status_code) == (409, 204)
    assert len(audit_events(superuser_engine, co.id, "department.deleted")) == 1
    assert (
        api.client.post("/api/v1/departments", json={"name": "X"}, headers=as_(co, "it_admin")).status_code
        == 403
    )


def test_company_details_readable_by_all_editable_by_company_admin(api, keycloak, co) -> None:
    assert api.client.get("/api/v1/company", headers=as_(co, "employee")).json()["id"] == str(co.id)
    assert (
        api.client.patch(
            "/api/v1/company", json={"name": "Renamed Ltd"}, headers=as_(co, "hr_manager")
        ).status_code
        == 403
    )
    updated = api.client.patch(
        "/api/v1/company", json={"name": "Renamed Ltd"}, headers=as_(co, "company_admin")
    )
    assert updated.status_code == 200 and updated.json()["name"] == "Renamed Ltd"


def test_me_describes_the_caller(api, keycloak, co, tenants) -> None:
    mine = api.client.get("/api/v1/me", headers=as_(co, "it_admin")).json()
    platform = api.client.get("/api/v1/me", headers=bearer(tenants.platform_admin_sub)).json()

    assert mine["type"] == "employee" and mine["employee"]["id"] == str(co.employees["it_admin"].id)
    assert mine["roles"] == ["it_admin"] and "employee:suspend" in mine["permissions"]
    assert "employee:reactivate" not in mine["permissions"]
    assert platform["type"] == "platform_admin" and platform["employee"] is None
