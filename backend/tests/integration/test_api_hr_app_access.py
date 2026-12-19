"""Phase 5: HR application access (`hr_app_user` <-> Keycloak `hr-app:user`) through the REAL app.

Authorization, tenant filters, RLS, business rules and audit are the real ones against `accesshub_test`; only the
token key, the mailer and the Keycloak admin client are swapped (the recording stand-in states what Keycloak holds;
the real client is tested against a temporary realm in test_keycloak_hr_app_access.py).

Decisions: D1 (role, no API permission), D2 (company admins only), D3 (R5: active employees only), D4 (409 when
not set up), D5 (the HR client's id is checked; a Finance id never grants Finance), D6 (revoke: Keycloak role
removed, every session ended, then the record), D7 (the IT passkey reset removes HR access, nothing else).
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from app.authz.permissions import EMPLOYEE_BASELINE
from app.services.context import HR_APP_NOT_SET_UP, HR_APP_SETUP_UNVERIFIED
from tests.support.api import api_client, bearer
from tests.support.fake_keycloak import FAKE_FINANCE_APP_CLIENT, FAKE_HR_APP_CLIENT, RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer
from tests.support.seed import SeededCompany, seed_company

pytestmark = pytest.mark.integration

HR = "hr_app_user"
R5 = "Roles can only be granted to active employees"
RESET_BODY = {"reason": "lost_device", "verification_method": "in_person", "ticket_reference": "INC-2001"}


@pytest.fixture(scope="module")
def api(test_database):
    with api_client(
        test_database.app_settings, keycloak_admin=RecordingKeycloakAdmin(), mailer=RecordingMailer()
    ) as (client, app):
        yield SimpleNamespace(client=client, app=app)


@pytest.fixture
def keycloak(api) -> RecordingKeycloakAdmin:
    """A fresh recorder for every test, with the HR application set up correctly (D5)."""
    api.app.state.keycloak_admin = fake = RecordingKeycloakAdmin()
    fake.hr_app_client_uuid = FAKE_HR_APP_CLIENT
    return fake


@pytest.fixture
def mail(api) -> RecordingMailer:
    api.app.state.mailer = recorder = RecordingMailer()
    return recorder


@pytest.fixture
def co(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        return seed_company(conn, f"hr{uuid.uuid4().hex[:8]}")


@pytest.fixture(scope="module")
def beta(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        return seed_company(conn, f"hrbeta{uuid.uuid4().hex[:6]}")


# ------------------------------------------------------------------ helpers


def as_(company: SeededCompany, person: str) -> dict[str, str]:
    return bearer(company.employees[person].keycloak_user_id, company)


def url(company: SeededCompany, person: str, role: str = HR) -> str:
    return f"/api/v1/employees/{company.employees[person].id}/roles/{role}"


def grant(api, company, target: str, actor: str = "company_admin"):
    return api.client.put(url(company, target), headers=as_(company, actor))


def revoke(api, company, target: str, actor: str = "company_admin"):
    return api.client.delete(url(company, target), headers=as_(company, actor))


def db_roles(superuser_engine, company, person: str) -> set[str]:
    with superuser_engine.connect() as su:
        rows = su.execute(
            text("SELECT role FROM accesshub.employee_roles WHERE employee_id = :e"),
            {"e": company.employees[person].id},
        )
        return {r[0] for r in rows}


def status_of(superuser_engine, company, person: str) -> str:
    with superuser_engine.connect() as su:
        return su.execute(
            text("SELECT status FROM accesshub.employees WHERE id = :e"), {"e": company.employees[person].id}
        ).scalar_one()


def audit(superuser_engine, company, action: str) -> list[dict]:
    with superuser_engine.connect() as su:
        rows = su.execute(
            text(
                "SELECT outcome, reason, target_id, details FROM accesshub.audit_events"
                " WHERE company_id = :c AND action = :a ORDER BY occurred_at"
            ),
            {"c": company.id, "a": action},
        ).mappings()
        return [dict(r) for r in rows]


def known_user(keycloak, company, person: str, sessions: int = 0) -> uuid.UUID:
    """Make the stand-in know the person's Keycloak account (enabled, with `sessions` open SSO sessions)."""
    employee = company.employees[person]
    keycloak.add_existing_user(employee.keycloak_user_id, employee.email, company.keycloak_org_id)
    keycloak.users[employee.keycloak_user_id]["enabled"] = True
    for _ in range(sessions):
        keycloak.add_session(employee.keycloak_user_id)
    return employee.keycloak_user_id


def holds_hr_access(superuser_engine, keycloak, company, person: str) -> None:
    """Set up: the person already has HR access in BOTH places (as after a successful grant)."""
    employee = company.employees[person]
    with superuser_engine.begin() as su:
        su.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'hr_app_user', :by)"
            ),
            {"c": company.id, "e": employee.id, "by": company.employees["company_admin"].keycloak_user_id},
        )
    keycloak.client_role_mappings.setdefault(employee.keycloak_user_id, set()).add(FAKE_HR_APP_CLIENT)


def has_hr(keycloak, company, person: str) -> bool:
    return keycloak.has_client_role(company.employees[person].keycloak_user_id, "hr-app")


def has_finance(keycloak, company, person: str) -> bool:
    return keycloak.has_client_role(company.employees[person].keycloak_user_id, "finance-app")


# ------------------------------------------------------------------ granting (D1, D2, D3, D5)


def test_a_company_admin_grants_hr_access_to_an_active_employee(api, keycloak, co, superuser_engine) -> None:
    response = grant(api, co, "employee")

    assert response.status_code == 200, response.text
    assert response.json()["roles"] == [HR]
    assert db_roles(superuser_engine, co, "employee") == {HR}
    assert has_hr(keycloak, co, "employee") and not has_finance(keycloak, co, "employee")
    assert keycloak.operations() == ["add_hr_app_role"]
    assert keycloak.touched_ids() == {co.employees["employee"].keycloak_user_id}  # only the target
    (event,) = audit(superuser_engine, co, "role.granted")
    assert (event["outcome"], event["target_id"], event["details"]) == (
        "success",
        co.employees["employee"].id,
        {"role": HR},
    )
    listed = api.client.get(
        f"/api/v1/employees/{co.employees['employee'].id}/roles", headers=as_(co, "hr_manager")
    )
    assert listed.json()["roles"] == [HR]  # visible to role:read holders


def test_hr_access_grants_no_accesshub_permission(api, keycloak, co) -> None:
    assert grant(api, co, "employee").status_code == 200

    me = api.client.get("/api/v1/me", headers=as_(co, "employee")).json()
    assert me["roles"] == [HR]
    assert set(me["permissions"]) == {p.value for p in EMPLOYEE_BASELINE}  # D1: the baseline, nothing more
    new_hire = {"email": f"x.{uuid.uuid4().hex[:6]}@co.test", "first_name": "X", "last_name": "Y"}
    assert api.client.post("/api/v1/employees", json=new_hire, headers=as_(co, "employee")).status_code == 403
    colleague = co.employees["it_admin"].id
    roles_of_colleague = api.client.get(f"/api/v1/employees/{colleague}/roles", headers=as_(co, "employee"))
    assert roles_of_colleague.status_code == 403  # no role:read either


@pytest.mark.parametrize("actor", ["hr_manager", "it_admin", "employee", "hr_app_holder"])
def test_only_company_admins_may_grant_or_revoke_hr_access(
    api, keycloak, co, superuser_engine, actor
) -> None:
    if actor == "hr_app_holder":  # holding HR access gives no say over it
        holds_hr_access(superuser_engine, keycloak, co, "employee")
        actor, target = "employee", "it_admin"
    else:
        target = "employee" if actor != "employee" else "it_admin"
    before = db_roles(superuser_engine, co, target)
    keycloak.calls.clear()

    granted = grant(api, co, target, actor=actor)
    revoked = revoke(api, co, target, actor=actor)

    assert (granted.status_code, revoked.status_code) == (403, 403)
    assert keycloak.calls == []  # refused before Keycloak is touched
    assert db_roles(superuser_engine, co, target) == before
    denials = [e for e in audit(superuser_engine, co, "authz.denied") if e["outcome"] == "denied"]
    assert len(denials) >= 2


@pytest.mark.parametrize("target", ["invited", "suspended", "offboarded"])
def test_r5_hr_access_only_for_active_employees(api, keycloak, co, superuser_engine, target) -> None:
    response = grant(api, co, target)

    assert response.status_code == 409 and response.json()["detail"] == R5
    assert keycloak.calls == [] and db_roles(superuser_engine, co, target) == set()


def test_r1_a_company_admin_cannot_grant_themselves_hr_access(api, keycloak, co, superuser_engine) -> None:
    response = grant(api, co, "company_admin")

    assert response.status_code == 403 and keycloak.calls == []
    assert audit(superuser_engine, co, "authz.denied")[-1]["reason"] == "rule_r1_self_role_change"


def test_when_the_hr_application_is_not_set_up_nothing_is_granted(
    api, keycloak, co, superuser_engine
) -> None:
    keycloak.hr_app_client_uuid = None  # e.g. the permanent realm (D4)

    response = grant(api, co, "employee")

    assert response.status_code == 409 and response.json()["detail"] == HR_APP_NOT_SET_UP
    assert db_roles(superuser_engine, co, "employee") == set()
    (failure,) = audit(superuser_engine, co, "role.granted")
    assert (failure["outcome"], failure["reason"]) == ("failure", "hr_app_not_configured")


def test_a_finance_client_id_by_mistake_never_grants_finance_access(
    api, keycloak, co, superuser_engine
) -> None:
    keycloak.hr_app_client_uuid = FAKE_FINANCE_APP_CLIENT  # misconfiguration: Finance also has a role `user`
    user_id = known_user(keycloak, co, "employee", sessions=2)

    response = grant(api, co, "employee")

    assert response.status_code == 409 and response.json()["detail"] == HR_APP_SETUP_UNVERIFIED
    assert not has_finance(keycloak, co, "employee") and not has_hr(keycloak, co, "employee")  # undone
    assert keycloak.users[user_id]["sessions"] == []  # a token issued in that instant cannot be renewed
    assert db_roles(superuser_engine, co, "employee") == set()  # the database part was rolled back
    (failure,) = audit(superuser_engine, co, "role.granted")
    assert (failure["outcome"], failure["reason"]) == ("failure", "hr_app_client_mismatch")


def test_a_finance_id_is_recognised_before_any_change_when_she_already_uses_finance(
    api, keycloak, co, superuser_engine
) -> None:
    keycloak.hr_app_client_uuid = FAKE_FINANCE_APP_CLIENT
    user_id = known_user(keycloak, co, "employee", sessions=1)
    keycloak.client_role_mappings[user_id] = {FAKE_FINANCE_APP_CLIENT}  # legitimately granted in Keycloak

    response = grant(api, co, "employee")

    assert response.status_code == 409 and response.json()["detail"] == HR_APP_SETUP_UNVERIFIED
    assert has_finance(keycloak, co, "employee")  # her real Finance access is NOT taken away
    assert keycloak.users[user_id]["sessions"] != []  # nothing was granted, so nothing to end
    assert db_roles(superuser_engine, co, "employee") == set()


def test_an_unknown_client_id_is_refused(api, keycloak, co, superuser_engine) -> None:
    keycloak.hr_app_client_uuid = uuid.uuid4()

    response = grant(api, co, "employee")

    assert response.status_code == 409 and response.json()["detail"] == HR_APP_SETUP_UNVERIFIED
    assert db_roles(superuser_engine, co, "employee") == set()
    assert audit(superuser_engine, co, "role.granted")[-1]["reason"] == "hr_app_role_not_found"


def test_keycloak_outage_during_the_grant_changes_nothing(api, keycloak, co, superuser_engine) -> None:
    keycloak.fail_on.add("add_hr_app_role")

    response = grant(api, co, "employee")

    assert response.status_code == 503
    assert db_roles(superuser_engine, co, "employee") == set() and not has_hr(keycloak, co, "employee")
    (failure,) = audit(superuser_engine, co, "role.granted")
    assert (failure["outcome"], failure["reason"]) == ("failure", "keycloak_unavailable")


def test_a_failed_commit_after_the_grant_takes_the_keycloak_role_away_again(
    api, keycloak, co, superuser_engine, monkeypatch
) -> None:
    armed = {"now": False}
    original_commit, original_add = AsyncSession.commit, keycloak.add_hr_app_role

    async def add_then_arm(user_id):
        added = await original_add(user_id)
        armed["now"] = True  # the NEXT commit (the grant's) fails
        return added

    async def commit(self):
        if armed["now"]:
            armed["now"] = False
            raise OperationalError("COMMIT", {}, Exception("simulated database failure"))
        return await original_commit(self)

    keycloak.add_hr_app_role = add_then_arm
    monkeypatch.setattr(AsyncSession, "commit", commit)

    with pytest.raises(OperationalError):
        grant(api, co, "employee")

    assert "remove_hr_app_role" in keycloak.operations()
    assert not has_hr(keycloak, co, "employee")  # Keycloak agrees with the database again: no access
    assert db_roles(superuser_engine, co, "employee") == set()


def test_granting_again_changes_nothing_and_is_audited_once(api, keycloak, co, superuser_engine) -> None:
    first, second = grant(api, co, "employee"), grant(api, co, "employee")

    assert first.json()["roles"] == second.json()["roles"] == [HR]
    assert len(audit(superuser_engine, co, "role.granted")) == 1
    assert has_hr(keycloak, co, "employee")


def test_granting_again_puts_back_a_keycloak_role_that_went_missing(
    api, keycloak, co, superuser_engine
) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    keycloak.client_role_mappings[co.employees["employee"].keycloak_user_id].clear()  # removed in Keycloak

    response = grant(api, co, "employee")

    assert response.status_code == 200 and has_hr(keycloak, co, "employee")
    (event,) = audit(superuser_engine, co, "role.granted")
    assert event["details"] == {"role": HR, "keycloak_resynced": True}


def test_a_suspended_holder_keeps_hr_access_and_a_repeated_grant_does_nothing(
    api, keycloak, co, superuser_engine
) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    assert (
        api.client.post(
            f"/api/v1/employees/{co.employees['employee'].id}/suspend", headers=as_(co, "company_admin")
        ).status_code
        == 200
    )
    keycloak.calls.clear()

    assert grant(api, co, "employee").status_code == 200
    assert keycloak.calls == []
    assert (
        api.client.post(
            f"/api/v1/employees/{co.employees['employee'].id}/reactivate", headers=as_(co, "hr_manager")
        ).status_code
        == 200
    )
    assert db_roles(superuser_engine, co, "employee") == {HR} and has_hr(keycloak, co, "employee")


# ------------------------------------------------------------------ revoking (D6)


def test_revoking_removes_the_keycloak_role_ends_every_session_then_updates_the_record(
    api, keycloak, co, superuser_engine
) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    user_id = known_user(keycloak, co, "employee", sessions=2)  # e.g. the portal and the HR application

    response = revoke(api, co, "employee")

    assert response.status_code == 200 and response.json()["roles"] == []
    assert keycloak.operations() == ["remove_hr_app_role", "logout_user"]  # role first, then the sessions
    assert not has_hr(keycloak, co, "employee") and keycloak.users[user_id]["sessions"] == []
    assert db_roles(superuser_engine, co, "employee") == set()
    (event,) = audit(superuser_engine, co, "role.revoked")
    assert (event["outcome"], event["details"]) == ("success", {"role": HR, "signed_out_everywhere": True})


def test_revoking_again_is_harmless(api, keycloak, co, superuser_engine) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    assert revoke(api, co, "employee").status_code == 200
    keycloak.calls.clear()

    again = revoke(api, co, "employee")

    assert again.status_code == 200 and again.json()["roles"] == []
    assert keycloak.operations() == ["remove_hr_app_role"]  # checked, nothing to remove, nobody signed out
    assert len(audit(superuser_engine, co, "role.revoked")) == 1


def test_a_revoke_that_fails_half_way_leaves_her_without_access_and_a_retry_finishes(
    api, keycloak, co, superuser_engine
) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    user_id = known_user(keycloak, co, "employee", sessions=1)
    keycloak.fail_once.add("logout_user")

    failed = revoke(api, co, "employee")

    assert failed.status_code == 503
    assert not has_hr(keycloak, co, "employee")  # fail-safe: no new HR token can carry the role
    assert db_roles(superuser_engine, co, "employee") == {HR}  # the record still says so: retry
    assert audit(superuser_engine, co, "role.revoked")[-1]["reason"] == "keycloak_unavailable"

    retried = revoke(api, co, "employee")

    assert retried.status_code == 200 and db_roles(superuser_engine, co, "employee") == set()
    assert keycloak.users[user_id]["sessions"] == []
    assert [e["outcome"] for e in audit(superuser_engine, co, "role.revoked")] == ["failure", "success"]


def test_keycloak_outage_before_the_removal_changes_nothing(api, keycloak, co, superuser_engine) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    keycloak.fail_on.add("remove_hr_app_role")

    assert revoke(api, co, "employee").status_code == 503
    assert has_hr(keycloak, co, "employee") and db_roles(superuser_engine, co, "employee") == {HR}
    assert "logout_user" not in keycloak.operations()


def test_revoking_where_the_hr_application_is_not_set_up(api, keycloak, co, superuser_engine) -> None:
    keycloak.hr_app_client_uuid = None
    assert revoke(api, co, "employee").status_code == 200 and keycloak.calls == []  # nothing to do

    holds_hr_access(superuser_engine, keycloak, co, "it_admin")  # recorded, but Keycloak cannot be checked
    response = revoke(api, co, "it_admin")

    assert response.status_code == 409 and response.json()["detail"] == HR_APP_NOT_SET_UP
    assert db_roles(superuser_engine, co, "it_admin") == {"it_admin", HR}  # never silently "revoked"


def test_revoking_clears_a_keycloak_role_the_record_did_not_know(api, keycloak, co, superuser_engine) -> None:
    user_id = known_user(keycloak, co, "employee", sessions=1)
    keycloak.client_role_mappings[user_id] = {FAKE_HR_APP_CLIENT}  # e.g. a failed undo left it behind

    response = revoke(api, co, "employee")

    assert response.status_code == 200 and not has_hr(keycloak, co, "employee")
    assert keycloak.users[user_id]["sessions"] == []
    (event,) = audit(superuser_engine, co, "role.revoked")
    assert event["details"] == {"role": HR, "signed_out_everywhere": True, "keycloak_only": True}


def test_a_finance_id_by_mistake_never_removes_finance_access(api, keycloak, co, superuser_engine) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    keycloak.hr_app_client_uuid = FAKE_FINANCE_APP_CLIENT
    keycloak.client_role_mappings[co.employees["employee"].keycloak_user_id].add(FAKE_FINANCE_APP_CLIENT)

    response = revoke(api, co, "employee")

    assert response.status_code == 409 and response.json()["detail"] == HR_APP_SETUP_UNVERIFIED
    assert has_finance(keycloak, co, "employee") and db_roles(superuser_engine, co, "employee") == {HR}


@pytest.mark.parametrize("wrong_id", ["finance", "unknown"])
@pytest.mark.parametrize("action", ["revoke", "offboard", "it_reset"])
def test_a_wrong_client_id_while_she_holds_real_hr_access_is_refused_never_reported_as_done(
    api, keycloak, mail, co, superuser_engine, action, wrong_id
) -> None:
    """Independent review (2026-12-07): the setting is changed to a wrong id (Finance's, or one that names no
    client) AFTER she was given HR access. Revoking, offboarding or the IT reset must not report success while her
    real `hr-app` role stays in Keycloak: each answers 409 and changes nothing (no session ended, no e-mail)."""
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    user_id = known_user(keycloak, co, "employee", sessions=1)
    keycloak.hr_app_client_uuid = FAKE_FINANCE_APP_CLIENT if wrong_id == "finance" else uuid.uuid4()
    target = co.employees["employee"].id

    if action == "revoke":
        response = revoke(api, co, "employee")
    elif action == "offboard":
        response = api.client.post(f"/api/v1/employees/{target}/offboard", headers=as_(co, "company_admin"))
    else:
        response = api.client.post(
            f"/api/v1/employees/{target}/passkeys/reset", headers=as_(co, "it_admin"), json=RESET_BODY
        )

    assert response.status_code == 409 and response.json()["detail"] == HR_APP_SETUP_UNVERIFIED
    assert keycloak.operations() == ["remove_hr_app_role"]  # refused before anything changed
    assert has_hr(keycloak, co, "employee") and not has_finance(keycloak, co, "employee")
    assert keycloak.users[user_id]["sessions"] != [] and keycloak.users[user_id]["enabled"] is True
    assert db_roles(superuser_engine, co, "employee") == {HR}
    assert status_of(superuser_engine, co, "employee") == "active"
    assert mail.sent == []
    assert all(e["outcome"] != "success" for e in audit(superuser_engine, co, "role.revoked"))


def test_granting_again_after_a_revoke_works(api, keycloak, co, superuser_engine) -> None:
    assert grant(api, co, "employee").status_code == 200
    assert revoke(api, co, "employee").status_code == 200
    assert grant(api, co, "employee").status_code == 200
    assert has_hr(keycloak, co, "employee") and db_roles(superuser_engine, co, "employee") == {HR}


# ------------------------------------------------------------------ another company (IDOR)


def test_another_companys_employee_is_invisible_and_keycloak_is_never_called(
    api, keycloak, co, beta, superuser_engine
) -> None:
    for person in ("employee", "it_admin"):
        target = f"/api/v1/employees/{beta.employees[person].id}/roles/{HR}"
        assert api.client.put(target, headers=as_(co, "company_admin")).status_code == 404
        assert api.client.delete(target, headers=as_(co, "company_admin")).status_code == 404

    assert keycloak.calls == []
    assert not {e.keycloak_user_id for e in beta.employees.values()} & keycloak.touched_ids()
    assert db_roles(superuser_engine, beta, "employee") == set()


# ------------------------------------------------------------------ offboarding and the IT reset (D7)


def test_offboarding_removes_hr_access_in_keycloak_first(api, keycloak, co, superuser_engine) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    known_user(keycloak, co, "employee", sessions=1)

    response = api.client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/offboard", headers=as_(co, "company_admin")
    )

    assert response.status_code == 200
    assert keycloak.operations()[:3] == ["remove_hr_app_role", "set_user_enabled", "logout_user"]
    assert not has_hr(keycloak, co, "employee") and db_roles(superuser_engine, co, "employee") == set()
    revoked = audit(superuser_engine, co, "role.revoked")
    assert [e["details"] for e in revoked] == [{"role": HR, "reason": "offboarded"}]


@pytest.mark.parametrize("problem", ["outage", "finance_id"])
def test_offboarding_changes_nothing_when_hr_access_cannot_be_removed(
    api, keycloak, co, superuser_engine, problem
) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    if problem == "outage":
        keycloak.fail_on.add("remove_hr_app_role")
    else:
        keycloak.hr_app_client_uuid = FAKE_FINANCE_APP_CLIENT
        keycloak.client_role_mappings[co.employees["employee"].keycloak_user_id].add(FAKE_FINANCE_APP_CLIENT)

    response = api.client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/offboard", headers=as_(co, "company_admin")
    )

    assert response.status_code == (503 if problem == "outage" else 409)
    assert "set_user_enabled" not in keycloak.operations()  # stopped before anything changed
    assert status_of(superuser_engine, co, "employee") == "active"
    assert db_roles(superuser_engine, co, "employee") == {HR}


def test_the_it_reset_removes_hr_access_and_keeps_every_other_role(
    api, keycloak, mail, co, superuser_engine
) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "hr_manager")  # hr_manager AND hr_app_user
    user_id = known_user(keycloak, co, "hr_manager", sessions=1)

    response = api.client.post(
        f"/api/v1/employees/{co.employees['hr_manager'].id}/passkeys/reset",
        headers=as_(co, "it_admin"),
        json=RESET_BODY,
    )

    assert response.status_code == 200, response.text
    assert keycloak.operations()[:3] == ["remove_hr_app_role", "set_user_enabled", "logout_user"]
    assert not has_hr(keycloak, co, "hr_manager") and keycloak.users[user_id]["sessions"] == []
    assert db_roles(superuser_engine, co, "hr_manager") == {"hr_manager"}  # only HR access went
    assert status_of(superuser_engine, co, "hr_manager") == "invited"  # re-invitation and re-activation
    (event,) = audit(superuser_engine, co, "role.revoked")
    assert event["details"] == {"role": HR, "reason": "passkey_reset"}
    # Back to `invited`: HR access can only be granted again after she re-activates (R5).
    again = grant(api, co, "hr_manager")
    assert again.status_code == 409 and again.json()["detail"] == R5


def test_the_it_reset_changes_nothing_when_hr_access_cannot_be_removed(
    api, keycloak, mail, co, superuser_engine
) -> None:
    holds_hr_access(superuser_engine, keycloak, co, "employee")
    keycloak.fail_on.add("remove_hr_app_role")

    response = api.client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/passkeys/reset",
        headers=as_(co, "it_admin"),
        json=RESET_BODY,
    )

    assert response.status_code == 503
    assert keycloak.operations() == ["remove_hr_app_role"]  # nothing else was attempted
    assert status_of(superuser_engine, co, "employee") == "active"
    assert db_roles(superuser_engine, co, "employee") == {HR} and has_hr(keycloak, co, "employee")
    assert mail.sent == []
