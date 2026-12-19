"""Phase 7 (ADR-0017, docs/phase-7-plan.md 10.3): temporary PERMISSION grants through the REAL app.

Authorization, tenant filters, row-level security, the migration 0007/0008 constraints and trigger and the audit
log are the real ones against `accesshub_test`; only the token key, the mailer and the Keycloak admin client are
swapped (the recording stand-in proves Keycloak is never asked to change anything for a grant).

Alice's journey: an employee asks for `employee:create` + `employee:invite`; the server adds the companion
`employee:read` and stores that FINAL list; a company administrator approves it with a fresh sign-in; the employee
can then do exactly those things - nothing else - until the grant is revoked, ended or runs out (database clock).
"""

from __future__ import annotations

import time
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import ARRAY, Text, inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.api.v1 import routes
from app.authz.permissions import (
    COMPANION_PERMISSIONS,
    ELEVATABLE_PERMISSIONS,
    NEVER_TEMPORARY,
    PERMISSION_FAMILIES,
    Permission,
    Role,
    permissions_for_roles,
)
from app.authz.principal import TenantPrincipal, _running_elevations
from app.db.models import PrivilegedAccessRequest
from tests.support.api import api_client, bearer
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer
from tests.support.seed import SeededCompany, seed_company

pytestmark = pytest.mark.integration

MINE = "/api/v1/me/privileged-access-requests"
ADMIN = "/api/v1/privileged-access-requests"
ACTIVITY = "/api/v1/audit-events/privileged"
REASON = "Onboarding two new hires, ticket HR-118"
RESET_BODY = {"reason": "lost_device", "verification_method": "in_person", "ticket_reference": "INC-7001"}
ALICE = ["employee:create", "employee:invite"]
ALICE_FINAL = ["employee:create", "employee:invite", "employee:read"]  # + the companion, sorted
HR_ONLY = sorted(PERMISSION_FAMILIES[Role.HR_MANAGER] - PERMISSION_FAMILIES[Role.IT_ADMIN] - NEVER_TEMPORARY)
IT_ONLY = sorted(PERMISSION_FAMILIES[Role.IT_ADMIN] - PERMISSION_FAMILIES[Role.HR_MANAGER] - NEVER_TEMPORARY)


# Every company this module creates. Its permission grants are deleted when the module ends - the convention of
# tests/integration/test_migration_0008.py: the 0008 downgrade refuses (by design) while any permission grant
# exists, so its round-trip test needs every earlier test to clean up after itself.
_COMPANIES: list[uuid.UUID] = []


@pytest.fixture(scope="module", autouse=True)
def _delete_this_modules_permission_grants(superuser_engine):
    yield
    with superuser_engine.begin() as conn:
        conn.execute(
            text(
                "DELETE FROM accesshub.privileged_access_requests"
                " WHERE permissions IS NOT NULL AND company_id = ANY (CAST(:ids AS uuid[]))"
            ),
            {"ids": list(_COMPANIES)},
        )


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
def mail(api) -> RecordingMailer:
    api.app.state.mailer = recorder = RecordingMailer()
    return recorder


@pytest.fixture
def co(superuser_engine) -> SeededCompany:
    """A fresh company for every test, so nobody has an open request yet."""
    with superuser_engine.begin() as conn:
        company = seed_company(conn, f"fga{uuid.uuid4().hex[:8]}")
    _COMPANIES.append(company.id)
    return company


@pytest.fixture(scope="module")
def beta(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        company = seed_company(conn, f"fgabeta{uuid.uuid4().hex[:6]}")
    _COMPANIES.append(company.id)
    return company


# ------------------------------------------------------------------ helpers


def as_(company: SeededCompany, person: str, **claims) -> dict[str, str]:
    return bearer(company.employees[person].keycloak_user_id, company, **claims)


def ask_for(api, company, person: str, permissions, minutes: int = 60, reason: str = REASON):
    body = {"permissions": permissions, "duration_minutes": minutes, "reason": reason}
    return api.client.post(MINE, json=body, headers=as_(company, person))


def ask_role(api, company, person: str, role: str = "hr_manager"):
    body = {"role": role, "duration_minutes": 30, "reason": REASON}
    return api.client.post(MINE, json=body, headers=as_(company, person))


def decide(api, company, request_id, action: str, actor: str = "company_admin"):
    return api.client.post(f"{ADMIN}/{request_id}/{action}", headers=as_(company, actor))


def granted(api, company, person: str, permissions, minutes: int = 60) -> str:
    """Request + approval through the API: the person holds exactly the final list from now on."""
    created = ask_for(api, company, person, permissions, minutes)
    assert created.status_code == 201, created.text
    approved = decide(api, company, created.json()["id"], "approve")
    assert approved.status_code == 200, approved.text
    return created.json()["id"]


def stored(superuser_engine, request_id) -> dict:
    with superuser_engine.connect() as su:
        return dict(
            su.execute(
                text("SELECT * FROM accesshub.privileged_access_requests WHERE id = :i"), {"i": request_id}
            )
            .mappings()
            .one()
        )


def stored_count(superuser_engine, company) -> int:
    """Requests stored for the company besides the ones the seed made (one closed request per company)."""
    with superuser_engine.connect() as su:
        return su.execute(
            text(
                "SELECT count(*) FROM accesshub.privileged_access_requests"
                " WHERE company_id = :c AND NOT (id = ANY (CAST(:seeded AS uuid[])))"
            ),
            {"c": company.id, "seeded": list(company.access_requests.values())},
        ).scalar_one()


def audit(superuser_engine, company, action: str) -> list[dict]:
    with superuser_engine.connect() as su:
        rows = su.execute(
            text(
                "SELECT actor_type, actor_id, outcome, reason, target_type, target_id, details"
                " FROM accesshub.audit_events WHERE company_id = :c AND action = :a ORDER BY occurred_at"
            ),
            {"c": company.id, "a": action},
        ).mappings()
        return [dict(r) for r in rows]


def tag(request_id, permission: str) -> dict[str, str | None]:
    """The elevation tag of an action a PERMISSION grant allowed: no role, the exact permission."""
    return {"access_request_id": str(request_id), "role": None, "permission": permission}


def new_hire(api, company, person: str):
    return api.client.post(
        "/api/v1/employees",
        json={
            "email": f"new.{uuid.uuid4().hex[:8]}@{company.slug}.test",
            "first_name": "New",
            "last_name": "Hire",
        },
        headers=as_(company, person),
    )


# Seeded permission grants (the superuser inserts them: the trigger only guards UPDATEs). Both shapes satisfy
# every CHECK of migrations 0007 and 0008; `:by` is the company admin.
_SEED = (
    "INSERT INTO accesshub.privileged_access_requests (id, company_id, employee_id, role, permissions,"
    " duration_minutes, reason, status, requested_at, decided_by_employee_id, decided_at, expires_at)"
    " VALUES (:id, :c, :e, NULL, CAST(:p AS text[]), 60, 'Seeded permission grant for tests', 'approved', {})"
)
_SHAPES = {
    "running": "now() - interval '10 minutes', :by, now() - interval '5 minutes', now() + interval '55 minutes'",
    "over": "now() - interval '125 minutes', :by, now() - interval '120 minutes', now() - interval '60 minutes'",
}


def seed_permission_grant(superuser_engine, company, person: str, permissions, *, shape: str) -> uuid.UUID:
    request_id = uuid.uuid4()
    with superuser_engine.begin() as conn:
        conn.execute(
            text(_SEED.format(_SHAPES[shape])),  # the shape comes from the fixed table above
            {
                "id": request_id,
                "c": company.id,
                "e": company.employees[person].id,
                "p": list(permissions),
                "by": company.employees["company_admin"].id,
            },
        )
    return request_id


# ------------------------------------------------------------------ Alice's journey


def test_alice_asks_for_two_permissions_and_gets_exactly_them_plus_the_companion(
    api, keycloak, mail, co, superuser_engine
) -> None:
    created = ask_for(api, co, "employee", ALICE)

    assert created.status_code == 201, created.text
    body = created.json()
    assert (body["role"], body["permissions"], body["granted_permissions"]) == (
        None,
        ALICE_FINAL,
        ALICE_FINAL,
    )
    assert body["status"] == "pending"
    row = stored(superuser_engine, body["id"])
    assert (row["role"], row["permissions"]) == (None, ALICE_FINAL)  # the FINAL list is what is stored
    (requested,) = audit(superuser_engine, co, "privileged_access.requested")
    assert requested["details"]["requested_permissions"] == ALICE  # what was asked, before the companion
    assert requested["details"]["permissions"] == ALICE_FINAL
    assert requested["details"]["role"] is None
    assert new_hire(api, co, "employee").status_code == 403  # pending: nothing yet

    open_for_admin = api.client.get(ADMIN, headers=as_(co, "company_admin")).json()
    (seen,) = [r for r in open_for_admin if r["id"] == body["id"]]
    assert seen["granted_permissions"] == ALICE_FINAL  # the approver sees exactly what will be given
    approved = decide(api, co, body["id"], "approve")
    assert approved.status_code == 200, approved.text
    assert approved.json()["granted_permissions"] == ALICE_FINAL
    (event,) = audit(superuser_engine, co, "privileged_access.approved")
    assert (event["details"]["role"], event["details"]["permissions"]) == (None, ALICE_FINAL)

    me = api.client.get("/api/v1/me", headers=as_(co, "employee")).json()
    assert me["roles"] == []  # standing roles are unchanged
    (elevation,) = me["elevations"]
    assert (elevation["access_request_id"], elevation["role"], elevation["permissions"]) == (
        body["id"], None, ALICE_FINAL
    )  # fmt: skip
    assert set(ALICE_FINAL) <= set(me["permissions"])
    assert me["permissions"] == sorted(p.value for p in permissions_for_roles([]) | set(_perms(ALICE_FINAL)))

    hire = new_hire(api, co, "employee")
    assert hire.status_code == 201, hire.text
    invited = api.client.post(
        f"/api/v1/employees/{hire.json()['id']}/invitations", json={}, headers=as_(co, "employee")
    )
    assert invited.status_code == 201, invited.text
    listed = api.client.get("/api/v1/employees?limit=200", headers=as_(co, "employee"))
    assert listed.status_code == 200
    assert co.employees["suspended"].id in {uuid.UUID(e["id"]) for e in listed.json()}  # the FULL list
    assert "status" in listed.json()[0]  # EmployeeOut, not the directory view
    assert keycloak.operations() == ["create_user", "add_organization_member"]  # the new hire only


def test_everything_the_grant_does_not_contain_stays_refused(
    api, keycloak, mail, co, superuser_engine
) -> None:
    granted(api, co, "employee", ALICE)
    target, someone = co.employees["it_admin"].id, co.employees["suspended"].id
    headers = as_(co, "employee")
    department = next(iter(co.departments.values()))

    refused = {
        "update": api.client.patch(f"/api/v1/employees/{target}", json={"job_title": "X"}, headers=headers),
        "suspend": api.client.post(f"/api/v1/employees/{target}/suspend", headers=headers),
        "reactivate": api.client.post(f"/api/v1/employees/{someone}/reactivate", headers=headers),
        "offboard": api.client.post(f"/api/v1/employees/{target}/offboard", headers=headers),
        "role read": api.client.get(f"/api/v1/employees/{target}/roles", headers=headers),
        "role assign": api.client.put(f"/api/v1/employees/{target}/roles/hr_manager", headers=headers),
        "credential read": api.client.get(f"/api/v1/employees/{target}/passkeys", headers=headers),
        "credential reset": api.client.post(
            f"/api/v1/employees/{target}/passkeys/reset", json=RESET_BODY, headers=headers
        ),
        "department": api.client.patch(
            f"/api/v1/departments/{department}", json={"name": "Y"}, headers=headers
        ),
        "approve": api.client.get(ADMIN, headers=headers),
        "activity": api.client.get(ACTIVITY, headers=headers),
        "company": api.client.patch("/api/v1/company", json={"name": "Z Ltd"}, headers=headers),
    }

    assert {name: r.status_code for name, r in refused.items()} == dict.fromkeys(refused, 403)
    denials = audit(superuser_engine, co, "authz.denied")
    assert all("elevation" not in d["details"] for d in denials)  # no false attribution to the grant
    assert keycloak.calls == [] and mail.sent == []


def test_every_action_names_the_grant_and_the_exact_permission(
    api, keycloak, mail, co, superuser_engine
) -> None:
    request_id = granted(api, co, "employee", ALICE)

    hire = new_hire(api, co, "employee").json()
    api.client.post(f"/api/v1/employees/{hire['id']}/invitations", json={}, headers=as_(co, "employee"))
    api.client.get("/api/v1/employees", headers=as_(co, "employee"))
    api.client.get(f"/api/v1/employees/{co.employees['suspended'].id}", headers=as_(co, "employee"))
    api.client.get(f"/api/v1/employees/{hire['id']}/invitations", headers=as_(co, "employee"))

    expected = {
        "employee.created": "employee:create",
        "invitation.created": "employee:invite",
        "employee.listed": "employee:read",
        "employee.viewed": "employee:read",
        "invitation.listed": "employee:invite",
    }
    for action, permission in expected.items():
        events = audit(superuser_engine, co, action)
        assert events, action
        assert {e["outcome"] for e in events} == {"success"}, action
        assert all(e["details"]["elevation"] == tag(request_id, permission) for e in events), action
    activity = api.client.get(f"{ACTIVITY}?access_request_id={request_id}", headers=as_(co, "company_admin"))
    assert activity.status_code == 200
    by_action = {e["action"]: e for e in activity.json() if e["under_temporary_role"]}
    assert set(expected) <= set(by_action)
    for action, permission in expected.items():
        assert (by_action[action]["access_request_id"], by_action[action]["role"], by_action[action]["permission"]) == (
            request_id, None, permission
        )  # fmt: skip
    lifecycle = [e for e in activity.json() if e["action"] == "privileged_access.approved"]
    assert [(e["role"], e["permission"], e["under_temporary_role"]) for e in lifecycle] == [
        (None, None, False)
    ]


def test_what_a_standing_role_allows_is_never_attributed_to_the_grant(
    api, keycloak, co, superuser_engine
) -> None:
    """Only what the grant ALONE allows is recorded under it; a read the standing role allows stays unaudited."""
    created = ask_for(api, co, "hr_manager", ["credential:read"])  # an HR manager borrowing one IT permission
    assert created.status_code == 201, created.text
    assert decide(api, co, created.json()["id"], "approve").status_code == 200

    api.client.get("/api/v1/employees", headers=as_(co, "hr_manager"))  # employee:read is standing
    passkeys = api.client.get(
        f"/api/v1/employees/{co.employees['employee'].id}/passkeys", headers=as_(co, "hr_manager")
    )

    assert passkeys.status_code == 200
    assert audit(superuser_engine, co, "employee.listed") == []
    (read,) = audit(superuser_engine, co, "credential.listed")
    assert read["details"]["elevation"] == tag(created.json()["id"], "credential:read")


# ------------------------------------------------------------------ an IT grant: credential:reset only (S17)


def test_a_credential_reset_grant_resets_but_reads_nothing_beyond_the_directory(
    api, keycloak, mail, co, superuser_engine
) -> None:
    request_id = granted(api, co, "employee", ["credential:reset"])
    assert stored(superuser_engine, request_id)["permissions"] == ["credential:reset"]  # no companion added
    headers = as_(co, "employee")
    target, hidden = co.employees["hr_manager"].id, co.employees["suspended"].id

    listed = api.client.get("/api/v1/employees?limit=200", headers=headers).json()
    assert "status" not in listed[0]  # the directory view only
    assert hidden not in {uuid.UUID(e["id"]) for e in listed}
    assert api.client.get(f"/api/v1/employees/{hidden}", headers=headers).status_code == 404
    assert "status" not in api.client.get(f"/api/v1/employees/{target}", headers=headers).json()
    assert api.client.get(f"/api/v1/employees/{target}/passkeys", headers=headers).status_code == 403
    assert api.client.get(f"/api/v1/employees/{target}/roles", headers=headers).status_code == 403

    admin = co.employees["company_admin"].id
    refused = api.client.post(f"/api/v1/employees/{admin}/passkeys/reset", json=RESET_BODY, headers=headers)
    assert refused.status_code == 403  # R3: only a company admin may act on a company admin
    (denial,) = [
        d
        for d in audit(superuser_engine, co, "authz.denied")
        if d["reason"] == "rule_r3_company_admin_target"
    ]
    assert denial["details"]["elevation"] == tag(request_id, "credential:reset")

    reset = api.client.post(f"/api/v1/employees/{target}/passkeys/reset", json=RESET_BODY, headers=headers)
    assert reset.status_code == 200, reset.text
    (event,) = audit(superuser_engine, co, "credential.reset")
    assert event["details"]["elevation"] == tag(request_id, "credential:reset")
    assert event["details"]["ticket_reference"] == "INC-7001"


# ------------------------------------------------------------------ request validation (422) and refusals


@pytest.mark.parametrize(
    "change",
    [
        {"role": "hr_manager", "permissions": ["employee:create"]},  # both
        {},  # neither
        {"role": None, "permissions": None},  # neither, spelled out
        {"permissions": []},  # empty
        {"permissions": ["employee:create", "employee:create"]},  # duplicate (S18): refused, never repaired
        {"permissions": ["employee:fly"]},  # unknown
        {"permissions": ["EMPLOYEE:CREATE"]},  # names are exact
        {"permissions": ["employee:create", "credential:reset"]},  # mixed families
        {"permissions": "employee:create"},  # not a list
        {"permissions": [["employee:create"]]},
        {"permissions": [None]},
        {"permissions": ["employee:read"] * 12},  # too long
        {"permissions": ["employee:create"], "employee_id": str(uuid.uuid4())},  # still no other fields
    ]
    + [{"permissions": [name.value]} for name in sorted(NEVER_TEMPORARY)]  # forbidden
    + [
        {"permissions": [name]} for name in ("self:read", "employee:read_directory", "privileged:request")
    ],  # baseline
)
def test_a_bad_permission_request_is_a_422_and_stores_nothing(api, co, superuser_engine, change) -> None:
    body = {"duration_minutes": 60, "reason": REASON} | {k: v for k, v in change.items()}

    response = api.client.post(MINE, json=body, headers=as_(co, "employee"))

    assert response.status_code == 422, response.text
    assert stored_count(superuser_engine, co) == 0
    assert "Traceback" not in response.text and "psycopg" not in response.text


@pytest.mark.parametrize("pair", [(hr, it) for hr in HR_ONLY for it in IT_ONLY])
def test_hr_only_and_it_only_permissions_are_never_mixed(api, co, superuser_engine, pair) -> None:
    assert ask_for(api, co, "employee", list(pair)).status_code == 422
    assert stored_count(superuser_engine, co) == 0


@pytest.mark.parametrize("name", sorted(p.value for p in ELEVATABLE_PERMISSIONS))
def test_every_elevatable_permission_can_be_asked_for_alone_with_its_companions(
    api, co, superuser_engine, name
) -> None:
    created = ask_for(api, co, "employee", [name])

    assert created.status_code == 201, created.text
    companions = sorted(p.value for p in COMPANION_PERMISSIONS.get(_perms([name])[0], frozenset()))
    assert created.json()["permissions"] == sorted({name, *companions})
    assert stored(superuser_engine, created.json()["id"])["permissions"] == created.json()["permissions"]


def test_a_request_fully_covered_by_standing_roles_is_refused(api, co, superuser_engine) -> None:
    response = ask_for(api, co, "hr_manager", ["employee:create", "employee:invite"])

    assert (response.status_code, response.json()["detail"]) == (409, "access_already_covered")
    assert stored_count(superuser_engine, co) == 0


def test_a_partly_covered_request_is_accepted_and_stored_whole(api, co, superuser_engine) -> None:
    standing = permissions_for_roles(["it_admin"])
    assert (
        _perms(["employee:read"])[0] in standing and _perms(["employee:invite"])[0] not in standing
    )  # premise

    created = ask_for(
        api, co, "it_admin", ["employee:invite"]
    )  # a permanent IT admin borrowing an HR permission

    assert created.status_code == 201, created.text
    assert created.json()["permissions"] == ["employee:invite", "employee:read"]


def test_one_open_request_at_a_time_across_both_kinds(api, co) -> None:
    first = ask_for(api, co, "employee", ALICE)
    assert first.status_code == 201
    assert ask_role(api, co, "employee").json()["detail"] == "access_request_open"
    assert decide(api, co, first.json()["id"], "reject").status_code == 200

    role_request = ask_role(api, co, "employee", "it_admin")
    assert role_request.status_code == 201
    second = ask_for(api, co, "employee", ["credential:read"])
    assert (second.status_code, second.json()["detail"]) == (409, "access_request_open")


def test_role_requests_still_work_and_show_their_permissions(api, co, superuser_engine) -> None:
    created = ask_role(api, co, "employee", "it_admin")

    assert created.status_code == 201, created.text
    body = created.json()
    expected = sorted(p.value for p in PERMISSION_FAMILIES[Role.IT_ADMIN])
    assert (body["role"], body["permissions"], body["granted_permissions"]) == ("it_admin", None, expected)
    assert (stored(superuser_engine, body["id"])["role"], stored(superuser_engine, body["id"])["permissions"]) == (
        "it_admin", None
    )  # fmt: skip
    (requested,) = audit(superuser_engine, co, "privileged_access.requested")
    assert (requested["details"]["role"], requested["details"]["permissions"]) == ("it_admin", None)
    assert "requested_permissions" not in requested["details"]
    assert decide(api, co, body["id"], "approve").status_code == 200
    (elevation,) = api.client.get("/api/v1/me", headers=as_(co, "employee")).json()["elevations"]
    assert (elevation["role"], elevation["permissions"]) == ("it_admin", expected)


# ------------------------------------------------------------------ approval rules (unchanged, now for permissions)


def test_approval_rules_apply_to_permission_requests(api, co, beta, superuser_engine) -> None:
    request_id = ask_for(api, co, "employee", ALICE).json()["id"]
    own = ask_for(api, co, "company_admin", ["credential:read"])
    assert own.status_code == 409  # a company admin already holds every elevatable permission

    assert (
        decide(api, co, request_id, "approve", actor="hr_manager").status_code == 403
    )  # not an administrator
    stale = api.client.post(
        f"{ADMIN}/{request_id}/approve", headers=as_(co, "company_admin", auth_time=int(time.time()) - 600)
    )
    assert stale.status_code == 401  # step-up: a sign-in under 5 minutes old
    assert decide(api, beta, request_id, "approve").status_code == 404  # another company: not found
    assert decide(api, beta, request_id, "reject").status_code == 404
    assert stored(superuser_engine, request_id)["status"] == "pending"
    mine = api.client.get(MINE, headers=as_(beta, "employee")).json()
    assert request_id not in {r["id"] for r in mine}
    assert request_id not in {
        r["id"] for r in api.client.get(ADMIN, headers=as_(beta, "company_admin")).json()
    }


def test_nobody_approves_their_own_permission_request(api, co, superuser_engine) -> None:
    created = ask_for(api, co, "hr_manager", ["credential:read"])
    assert created.status_code == 201
    with superuser_engine.begin() as conn:  # make the HR manager an administrator too
        conn.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'company_admin', :by)"
            ),
            {
                "c": co.id,
                "e": co.employees["hr_manager"].id,
                "by": co.employees["company_admin"].keycloak_user_id,
            },
        )

    assert decide(api, co, created.json()["id"], "approve", actor="hr_manager").status_code == 403
    assert stored(superuser_engine, created.json()["id"])["status"] == "pending"
    assert [d["reason"] for d in audit(superuser_engine, co, "authz.denied")] == ["rule_pam_self_approval"]


def test_a_cross_tenant_grant_never_counts_in_another_company(api, co, beta) -> None:
    granted(api, co, "employee", ALICE)

    assert api.client.get("/api/v1/me", headers=as_(beta, "employee")).json()["elevations"] == []
    target = beta.employees["suspended"].id
    assert api.client.get(f"/api/v1/employees/{target}", headers=as_(co, "employee")).status_code == 404


# ------------------------------------------------------------------ end of a grant


def test_a_revoked_grant_stops_counting_at_once(api, co, superuser_engine) -> None:
    request_id = granted(api, co, "employee", ALICE)

    assert decide(api, co, request_id, "revoke").status_code == 200

    assert new_hire(api, co, "employee").status_code == 403
    assert api.client.get("/api/v1/me", headers=as_(co, "employee")).json()["elevations"] == []
    (event,) = audit(superuser_engine, co, "privileged_access.revoked")
    assert (event["details"]["permissions"], event["details"]["reason"]) == (ALICE_FINAL, "administrator")


def test_a_grant_ended_by_its_holder_stops_counting_at_once(api, co, superuser_engine) -> None:
    request_id = granted(api, co, "employee", ALICE)

    ended = api.client.post(f"{MINE}/{request_id}/cancel", headers=as_(co, "employee"))

    assert (ended.status_code, ended.json()["status"]) == (200, "revoked")
    assert new_hire(api, co, "employee").status_code == 403
    (event,) = audit(superuser_engine, co, "privileged_access.revoked")
    assert (event["details"]["permissions"], event["details"]["reason"]) == (ALICE_FINAL, "requester")


def test_an_expired_grant_gives_nothing_and_its_expiry_is_recorded(api, co, superuser_engine) -> None:
    over = seed_permission_grant(superuser_engine, co, "employee", ALICE_FINAL, shape="over")

    assert api.client.get("/api/v1/me", headers=as_(co, "employee")).json()["elevations"] == []
    assert new_hire(api, co, "employee").status_code == 403  # the DATABASE clock says it is over
    assert (
        ask_for(api, co, "employee", ["credential:read"]).status_code == 201
    )  # noticing it stores 'expired'

    assert stored(superuser_engine, over)["status"] == "expired"
    (event,) = audit(superuser_engine, co, "privileged_access.expired")
    assert (event["actor_type"], event["target_id"]) == ("system", over)
    assert (event["details"]["role"], event["details"]["permissions"], event["details"]["was"]) == (
        None, ALICE_FINAL, "grant"
    )  # fmt: skip
    assert "elevation" not in event["details"]


def test_a_running_grant_counts_until_its_time_by_the_database_clock(api, co, superuser_engine) -> None:
    running = seed_permission_grant(superuser_engine, co, "employee", ["credential:read"], shape="running")

    me = api.client.get("/api/v1/me", headers=as_(co, "employee")).json()
    (elevation,) = me["elevations"]
    assert (elevation["access_request_id"], elevation["permissions"]) == (str(running), ["credential:read"])
    assert 0 < elevation["seconds_left"] <= 55 * 60
    target = co.employees["hr_manager"].id
    assert (
        api.client.get(f"/api/v1/employees/{target}/passkeys", headers=as_(co, "employee")).status_code == 200
    )


# ------------------------------------------------------------------ lifecycle (S9) and R3 (S10)


@pytest.mark.parametrize(
    "path, actor, reason",
    [
        ("suspend", "hr_manager", "employee_suspended"),
        ("offboard", "company_admin", "employee_offboarded"),
        ("passkeys/reset", "it_admin", "passkeys_reset"),
    ],
)
def test_lifecycle_changes_end_a_permission_grant(
    api, keycloak, mail, co, superuser_engine, path, actor, reason
) -> None:
    request_id = granted(api, co, "employee", ALICE)
    body = RESET_BODY if path == "passkeys/reset" else None

    response = api.client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/{path}", json=body, headers=as_(co, actor)
    )

    assert response.status_code == 200, response.text
    row = stored(superuser_engine, request_id)
    assert (row["status"], row["close_reason"]) == ("revoked", reason)
    (event,) = audit(superuser_engine, co, "privileged_access.revoked")
    assert (event["details"]["permissions"], event["details"]["reason"]) == (ALICE_FINAL, reason)


def test_suspending_the_company_ends_a_permission_grant(api, keycloak, co, tenants, superuser_engine) -> None:
    request_id = granted(api, co, "employee", ALICE)

    response = api.client.patch(
        f"/api/v1/platform/companies/{co.id}",
        json={"status": "suspended"},
        headers=bearer(tenants.platform_admin_sub),
    )

    assert response.status_code == 200, response.text
    assert (stored(superuser_engine, request_id)["status"], stored(superuser_engine, request_id)["close_reason"]) == (
        "revoked", "company_suspended"
    )  # fmt: skip


def test_a_permanent_role_change_does_not_end_a_permission_grant(api, keycloak, co, superuser_engine) -> None:
    """Owner decision (2026-12-08): Phase 6 behaviour is kept - granting or revoking a permanent role does not
    close a temporary grant."""
    request_id = granted(api, co, "employee", ALICE)

    added = api.client.put(
        f"/api/v1/employees/{co.employees['employee'].id}/roles/it_admin", headers=as_(co, "company_admin")
    )

    assert added.status_code == 200, added.text
    assert stored(superuser_engine, request_id)["status"] == "approved"
    assert new_hire(api, co, "employee").status_code == 201


def test_a_suspend_grant_cannot_suspend_a_company_admin(api, keycloak, co, superuser_engine) -> None:
    """R3 (S10): standing-role business rules are never satisfied by a grant."""
    request_id = granted(api, co, "employee", ["employee:suspend"])
    assert stored(superuser_engine, request_id)["permissions"] == ["employee:read", "employee:suspend"]

    refused = api.client.post(
        f"/api/v1/employees/{co.employees['company_admin'].id}/suspend", headers=as_(co, "employee")
    )
    allowed = api.client.post(
        f"/api/v1/employees/{co.employees['it_admin'].id}/suspend", headers=as_(co, "employee")
    )

    assert (refused.status_code, allowed.status_code) == (403, 200)
    (denial,) = [
        d
        for d in audit(superuser_engine, co, "authz.denied")
        if d["reason"] == "rule_r3_company_admin_target"
    ]
    assert denial["details"]["elevation"] == tag(request_id, "employee:suspend")
    (suspension,) = audit(superuser_engine, co, "employee.suspended")
    assert suspension["details"]["elevation"] == tag(request_id, "employee:suspend")


def test_the_whole_permission_workflow_never_calls_keycloak(api, keycloak, co) -> None:
    request_id = granted(api, co, "employee", ["credential:read"])
    api.client.get(MINE, headers=as_(co, "employee"))
    api.client.get(ADMIN, headers=as_(co, "company_admin"))
    decide(api, co, request_id, "revoke")
    second = ask_for(api, co, "employee", ALICE).json()["id"]
    decide(api, co, second, "reject")

    assert keycloak.calls == []


# ------------------------------------------------------------------ Stage 7.6: the admin console's requests by hand

# Everything the admin console can send (frontend/src/admin/employees.ts) plus the lifecycle actions it never offers,
# each with the ONE permission its route declares. The order is safe for a run in which one of them is allowed.
_CONSOLE_REQUESTS = (
    ("create", "employee:create"),
    ("list invitations", "employee:invite"),
    ("revoke invitation", "employee:invite"),
    ("send invitation", "employee:invite"),
    ("read roles", "role:read"),
    ("assign a role", "role:assign"),
    ("update", "employee:update"),
    ("suspend", "employee:suspend"),
    ("reactivate", "employee:reactivate"),
    ("offboard", "employee:offboard"),
)
_CREATED = {"create", "send invitation"}  # 201; every other allowed request answers 200


def replay_console(api, company, person: str) -> dict[str, object]:
    """Sends every admin-console request by hand - as a script would, whatever the page shows - and returns what came
    back: a status per request, and whether the list and one employee came back as FULL records (employee:read).
    The sender is never a target (rules R1/R2 would refuse that for another reason)."""
    headers = as_(company, person)
    e = company.employees
    invited, invitation, target = e["invited"].id, company.invitations["invited"].id, e["it_admin"].id
    people = f"/api/v1/employees/{invited}/invitations"
    calls = {
        "create": lambda: new_hire(api, company, person),
        "list invitations": lambda: api.client.get(people, headers=headers),
        "revoke invitation": lambda: api.client.delete(f"{people}/{invitation}", headers=headers),
        "send invitation": lambda: api.client.post(people, headers=headers),
        "read roles": lambda: api.client.get(f"/api/v1/employees/{target}/roles", headers=headers),
        "assign a role": lambda: api.client.put(
            f"/api/v1/employees/{target}/roles/hr_app_user", headers=headers
        ),
        "update": lambda: api.client.patch(
            f"/api/v1/employees/{target}", json={"job_title": "Changed"}, headers=headers
        ),
        "suspend": lambda: api.client.post(f"/api/v1/employees/{target}/suspend", headers=headers),
        "reactivate": lambda: api.client.post(
            f"/api/v1/employees/{e['suspended'].id}/reactivate", headers=headers
        ),
        "offboard": lambda: api.client.post(f"/api/v1/employees/{target}/offboard", headers=headers),
    }
    statuses = {name: calls[name]().status_code for name, _ in _CONSOLE_REQUESTS}
    listed = api.client.get("/api/v1/employees", headers=headers)
    viewed = api.client.get(f"/api/v1/employees/{e['company_admin'].id}", headers=headers)
    assert listed.status_code == viewed.status_code == 200  # the baseline directory, for every employee
    assert listed.json()
    return {
        "statuses": statuses,
        "full list": all("status" in row for row in listed.json()),
        "full record": "status" in viewed.json(),
    }


@pytest.mark.parametrize(
    "permission",
    [
        "employee:read",
        "employee:create",
        "employee:invite",
        "employee:update",
        "employee:suspend",
        "employee:reactivate",
        "employee:offboard",
        "role:read",
    ],
)
def test_a_grant_lets_the_console_do_exactly_what_its_permissions_allow(
    api, keycloak, mail, co, permission
) -> None:
    """Stage 7.6: a grant of ONE permission (plus its companion) allows exactly its own console requests - update,
    suspend, reactivate and offboard each independently - and the backend refuses every other one, whatever a page
    shows or a script sends. employee:create alone reads nothing beyond the baseline directory."""
    granted(api, co, "employee", [permission])
    allowed = {permission, *(p.value for p in COMPANION_PERMISSIONS.get(Permission(permission), ()))}

    seen = replay_console(api, co, "employee")

    expected = {
        name: (201 if name in _CREATED else 200) if needed in allowed else 403
        for name, needed in _CONSOLE_REQUESTS
    }
    assert seen["statuses"] == expected
    assert seen["full list"] is seen["full record"] is ("employee:read" in allowed)


@pytest.mark.parametrize("end", ["revoked", "expired"])
def test_an_ended_grant_lets_the_console_do_nothing(api, keycloak, mail, co, superuser_engine, end) -> None:
    """Stage 7.6: once a grant is revoked, or its time is up by the database clock, every console request is refused
    and only the baseline directory is left - nothing a page still shows can be used."""
    hr = ["employee:create", "employee:invite", "employee:update", "employee:suspend", "employee:reactivate"]
    everything = [*hr, "employee:offboard", "role:read"]
    if end == "revoked":
        request_id = granted(api, co, "employee", everything)
        assert decide(api, co, request_id, "revoke").status_code == 200
    else:
        seed_permission_grant(
            superuser_engine, co, "employee", sorted([*everything, "employee:read"]), shape="over"
        )

    seen = replay_console(api, co, "employee")

    assert seen == {
        "statuses": {name: 403 for name, _ in _CONSOLE_REQUESTS},
        "full list": False,
        "full record": False,
    }
    assert keycloak.calls == [] and mail.sent == []


def test_a_standing_hr_manager_replays_the_console_as_before(api, keycloak, mail, co) -> None:
    """Phase 5/6 unchanged: a permanent HR manager may do everything HR may, still refused role:assign."""
    seen = replay_console(api, co, "hr_manager")

    hr = {p.value for p in permissions_for_roles([Role.HR_MANAGER.value])}
    expected = {
        name: (201 if name in _CREATED else 200) if needed in hr else 403
        for name, needed in _CONSOLE_REQUESTS
    }
    assert seen["statuses"]["assign a role"] == 403 and seen["statuses"]["read roles"] == 200
    assert seen == {"statuses": expected, "full list": True, "full record": True}


# ------------------------------------------------------------------ fail closed (S14) and /me (area F)

# Each malformed grant below is refused by migration 0007/0008's constraints. To prove the APPLICATION fails
# closed on its own, the constraints are dropped and the row inserted inside ONE transaction that is always
# rolled back (nothing is committed; the schema is unchanged afterwards).
_CONSTRAINTS = (
    "privileged_access_requests_role_check",
    "privileged_access_requests_role_xor_permissions",
    "privileged_access_requests_permissions_shape",
    "privileged_access_requests_permissions_one_family",
    "privileged_access_requests_permissions_companions",
)
_RUNNING = (
    "INSERT INTO accesshub.privileged_access_requests (id, company_id, employee_id, role, permissions,"
    " duration_minutes, reason, status, requested_at, decided_by_employee_id, decided_at, expires_at)"
    " VALUES (:id, :c, :e, :role, CAST(:p AS text[]), 60, 'Malformed grant for tests', 'approved',"
    " now() - interval '10 minutes', :by, now() - interval '5 minutes', now() + interval '55 minutes')"
)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "role, permissions",
    [
        ("hr_manager", ["employee:read"]),  # both set
        (None, None),  # neither set
        ("company_admin", None),  # a role that can never be temporary
        ("platform_admin", None),  # an unknown role
        (None, []),  # empty list
        (None, ["employee:read", "employee:read"]),  # duplicate
        (None, ["employee:read", None]),  # a NULL name
        (None, ["employee:fly"]),  # unknown name
        (None, ["role:assign"]),  # never temporary
        (None, ["self:read"]),  # baseline
        (None, ["employee:create", "credential:reset"]),  # mixed families
        (None, ["employee:suspend"]),  # missing companion
        (None, ["employee:invite", "employee:read", "role:assign"]),  # one bad name spoils the whole grant
    ],
)
async def test_a_malformed_grant_gives_nothing_is_not_listed_and_takes_nothing_away(
    test_database, co, role, permissions
) -> None:
    person = co.employees["it_admin"]  # a standing role: it must survive untouched
    engine = create_async_engine(test_database.superuser_url)  # the superuser IGNORES row-level security
    try:
        async with engine.connect() as conn:
            await conn.begin()
            for name in _CONSTRAINTS:  # fixed names above, never from input
                await conn.execute(
                    text(f"ALTER TABLE accesshub.privileged_access_requests DROP CONSTRAINT {name}")
                )
            await conn.execute(
                text(_RUNNING),
                {
                    "id": uuid.uuid4(),
                    "c": co.id,
                    "e": person.id,
                    "role": role,
                    "p": permissions,
                    "by": co.employees["company_admin"].id,
                },
            )
            session = AsyncSession(bind=conn)
            elevations = await _running_elevations(session, co.id, person.id)
            principal = TenantPrincipal(
                subject=person.keycloak_user_id,
                employee_id=person.id,
                company_id=co.id,
                roles=frozenset({"it_admin"}),
                elevations=elevations,
            )
            me = await routes.me(session=session, principal=principal)
            await session.close()
            await conn.rollback()
    finally:
        await engine.dispose()

    assert elevations == ()
    assert principal.permissions == permissions_for_roles(["it_admin"])  # nothing added, nothing taken away
    assert me.elevations == []
    assert me.permissions == sorted(p.value for p in permissions_for_roles(["it_admin"]))


@pytest.mark.anyio
async def test_the_malformed_grant_harness_does_see_a_well_formed_grant(test_database, co) -> None:
    """The control for the test above: the same harness finds a well-formed grant - so an empty result there
    is the application failing closed, not the harness missing the row."""
    person = co.employees["employee"]
    engine = create_async_engine(test_database.superuser_url)
    try:
        async with engine.connect() as conn:
            await conn.begin()
            for name in _CONSTRAINTS:
                await conn.execute(
                    text(f"ALTER TABLE accesshub.privileged_access_requests DROP CONSTRAINT {name}")
                )
            await conn.execute(
                text(_RUNNING),
                {"id": uuid.uuid4(), "c": co.id, "e": person.id, "role": None, "p": ALICE_FINAL,
                 "by": co.employees["company_admin"].id},
            )  # fmt: skip
            session = AsyncSession(bind=conn)
            elevations = await _running_elevations(session, co.id, person.id)
            await session.close()
            await conn.rollback()
    finally:
        await engine.dispose()

    (elevation,) = elevations
    assert (elevation.role, sorted(p.value for p in elevation.permissions)) == (None, ALICE_FINAL)


def test_the_constraints_are_all_still_in_place(superuser_engine) -> None:
    """After the rolled-back tests above, migration 0007/0008's constraints are unchanged."""
    with superuser_engine.connect() as su:
        names = set(
            su.execute(
                text(
                    "SELECT conname FROM pg_constraint"
                    " WHERE conrelid = 'accesshub.privileged_access_requests'::regclass AND convalidated"
                )
            ).scalars()
        )
    assert set(_CONSTRAINTS) <= names


# ------------------------------------------------------------------ the ORM model matches migration 0008


def test_the_orm_model_matches_the_two_changed_columns(superuser_engine) -> None:
    with superuser_engine.connect() as su:
        columns = {
            c["name"]: c for c in inspect(su).get_columns("privileged_access_requests", schema="accesshub")
        }
    model = PrivilegedAccessRequest.__table__.columns
    assert columns["role"]["nullable"] is True and model["role"].nullable is True
    assert columns["permissions"]["nullable"] is True and model["permissions"].nullable is True
    assert isinstance(columns["permissions"]["type"], ARRAY) and isinstance(model["permissions"].type, ARRAY)
    assert isinstance(columns["permissions"]["type"].item_type, Text)
    assert isinstance(model["permissions"].type.item_type, Text)


def _perms(names) -> list[Permission]:
    return [Permission(n) for n in names]
