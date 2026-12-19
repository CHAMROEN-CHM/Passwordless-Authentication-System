"""Phase 6 (basic PAM, ADR-0009): temporary roles with approval, expiry and audit, through the REAL app.

Authorization, tenant filters, row-level security, the migration-0007 trigger and the audit log are the real ones
against `accesshub_test`; only the token key, the mailer and the Keycloak admin client are swapped (the recording
stand-in proves Keycloak is never asked to change anything for a temporary role).

Requirements checked here (user's approval of 2026-12-07):
* the DATABASE clock decides whether a grant counts - on every request, with no background job;
* every action done under a temporary role names the exact approved request (`details.elevation`);
* nobody approves their own request; approval needs a fresh passkey sign-in (step-up);
* suspension, offboarding, the IT passkey reset and a company suspension end grants and cancel requests;
* company isolation and the existing permission rules stay as they were.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from app.mail.mailer import MailDeliveryError
from tests.support.api import api_client, bearer
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer
from tests.support.seed import SeededCompany, seed_access_request, seed_company

pytestmark = pytest.mark.integration

MINE = "/api/v1/me/privileged-access-requests"
ADMIN = "/api/v1/privileged-access-requests"
ACTIVITY = "/api/v1/audit-events/privileged"
REASON = "Covering payroll corrections, ticket INC-4711"
STEP_UP = 'Bearer error="insufficient_user_authentication"'
RESET_BODY = {"reason": "lost_device", "verification_method": "in_person", "ticket_reference": "INC-6001"}
# Reads that only a temporary role allows are recorded under these audit actions (review F2).
READ_ACTIONS = ("employee.listed", "employee.viewed", "role.listed", "invitation.listed", "credential.listed")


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
        return seed_company(conn, f"pam{uuid.uuid4().hex[:8]}")


@pytest.fixture(scope="module")
def beta(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        return seed_company(conn, f"pambeta{uuid.uuid4().hex[:6]}")


# ------------------------------------------------------------------ helpers


def as_(company: SeededCompany, person: str, **claims) -> dict[str, str]:
    return bearer(company.employees[person].keycloak_user_id, company, **claims)


def stale(company: SeededCompany, person: str) -> dict[str, str]:
    """A token whose sign-in is 10 minutes old: fine for most things, too old for step-up actions."""
    return as_(company, person, auth_time=int(time.time()) - 600)


def ask(api, company, person: str, role: str = "hr_manager", minutes: int = 30, reason: str = REASON):
    return api.client.post(
        MINE, json={"role": role, "duration_minutes": minutes, "reason": reason}, headers=as_(company, person)
    )


def decide(api, company, request_id, action: str, actor: str = "company_admin", headers=None):
    return api.client.post(f"{ADMIN}/{request_id}/{action}", headers=headers or as_(company, actor))


def granted(api, company, person: str, role: str = "hr_manager", minutes: int = 30) -> str:
    """Request + approval through the API: the person holds `role` temporarily from now on."""
    created = ask(api, company, person, role, minutes)
    assert created.status_code == 201, created.text
    approved = decide(api, company, created.json()["id"], "approve")
    assert approved.status_code == 200, approved.text
    return created.json()["id"]


def stored(superuser_engine, request_id) -> dict:
    with superuser_engine.connect() as su:
        return dict(
            su.execute(
                text(
                    "SELECT *, expires_at - decided_at AS window FROM accesshub.privileged_access_requests"
                    " WHERE id = :i"
                ),
                {"i": request_id},
            )
            .mappings()
            .one()
        )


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


def can_read_roles(api, company, person: str) -> int:
    """GET /employees/{id}/roles needs role:read - hr_manager and it_admin have it, the baseline does not."""
    target = company.employees["employee"].id
    return api.client.get(f"/api/v1/employees/{target}/roles", headers=as_(company, person)).status_code


def new_hire(api, company, person: str):
    return api.client.post(
        "/api/v1/employees",
        json={"email": f"new.{uuid.uuid4().hex[:8]}@{company.slug}.test", "first_name": "New", "last_name": "Hire"},
        headers=as_(company, person),
    )


def tag(request_id, role: str, permission: str) -> dict[str, str]:
    """The elevation tag. Phase 7 (ADR-0017 Decision G, docs/phase-7-plan.md 10.7) added `permission` - the
    exact permission the grant gave; `access_request_id` and `role` are unchanged."""
    return {"access_request_id": str(request_id), "role": role, "permission": permission}


def employee_status(superuser_engine, employee_id) -> str:
    with superuser_engine.connect() as su:
        return su.execute(
            text("SELECT status FROM accesshub.employees WHERE id = :i"), {"i": employee_id}
        ).scalar_one()


class MailerFailingAfter(RecordingMailer):
    """Delivers the first `ok` messages, then the mail server is unreachable."""

    def __init__(self, ok: int) -> None:
        super().__init__()
        self.ok = ok

    async def send(self, message) -> None:
        if len(self.sent) >= self.ok:
            raise MailDeliveryError("SMTPServerDisconnected")
        await super().send(message)


# ------------------------------------------------------------------ requesting


def test_an_employee_asks_for_a_temporary_role_and_gets_nothing_until_it_is_approved(
    api, keycloak, co, superuser_engine
) -> None:
    response = ask(api, co, "employee", "hr_manager", 30)

    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["role"], body["duration_minutes"], body["status"], body["reason"]) == (
        "hr_manager", 30, "pending", REASON
    )  # fmt: skip
    assert body["employee_id"] == str(co.employees["employee"].id)
    assert body["expires_at"] is None and body["seconds_left"] is None and body["decided_by_name"] is None
    requested_at = datetime.fromisoformat(body["requested_at"])
    assert datetime.fromisoformat(body["pending_until"]) - requested_at == timedelta(hours=24)
    row = stored(superuser_engine, body["id"])
    assert "pending_until" not in row  # not stored: computed from requested_at by the database
    assert (row["status"], row["company_id"]) == ("pending", co.id)
    (event,) = audit(superuser_engine, co, "privileged_access.requested")
    assert (event["actor_id"], event["target_type"], str(event["target_id"])) == (
        co.employees["employee"].id, "privileged_access_request", body["id"]
    )  # fmt: skip
    assert event["details"]["reason"] == REASON and event["details"]["duration_minutes"] == 30
    assert can_read_roles(api, co, "employee") == 403  # a request alone grants nothing
    me = api.client.get("/api/v1/me", headers=as_(co, "employee")).json()
    assert me["elevations"] == [] and "employee:create" not in me["permissions"]
    assert keycloak.calls == []


@pytest.mark.parametrize(
    "body",
    [
        {"role": "company_admin", "duration_minutes": 30, "reason": REASON},  # decision Q2
        {"role": "hr_app_user", "duration_minutes": 30, "reason": REASON},
        {"role": "hr_manager", "duration_minutes": 45, "reason": REASON},  # decision Q4
        {"role": "hr_manager", "duration_minutes": 480, "reason": REASON},
        {"role": "hr_manager", "duration_minutes": 30, "reason": "short"},
        {"role": "hr_manager", "duration_minutes": 30},
        {"role": "hr_manager", "duration_minutes": 30, "reason": REASON, "employee_id": str(uuid.uuid4())},
        {"role": "hr_manager", "duration_minutes": 30, "reason": REASON, "status": "approved"},
    ],
)
def test_only_the_approved_roles_and_durations_can_be_requested(api, keycloak, co, superuser_engine, body) -> None:
    response = api.client.post(MINE, json=body, headers=as_(co, "employee"))

    assert response.status_code == 422
    assert audit(superuser_engine, co, "privileged_access.requested") == []


@pytest.mark.parametrize(
    "person, role", [("hr_manager", "hr_manager"), ("it_admin", "it_admin"), ("company_admin", "it_admin")]
)
def test_a_role_your_standing_roles_already_cover_cannot_be_requested(api, keycloak, co, person, role) -> None:
    response = ask(api, co, person, role)

    assert (response.status_code, response.json()["detail"]) == (409, "access_already_covered")


def test_one_open_request_at_a_time(api, keycloak, co) -> None:
    first = ask(api, co, "employee", "hr_manager")
    second = ask(api, co, "employee", "it_admin")
    assert (first.status_code, second.status_code, second.json()["detail"]) == (201, 409, "access_request_open")

    api.client.post(f"{MINE}/{first.json()['id']}/cancel", headers=as_(co, "employee"))
    assert ask(api, co, "employee", "it_admin").status_code == 201


def test_a_request_older_than_24_hours_is_closed_as_expired_and_does_not_block(
    api, keycloak, co, superuser_engine
) -> None:
    with superuser_engine.begin() as conn:
        old = seed_access_request(conn, co, "employee", shape="stale_pending")

    response = ask(api, co, "employee", "hr_manager")

    assert response.status_code == 201, response.text
    assert stored(superuser_engine, old)["status"] == "expired"
    (event,) = audit(superuser_engine, co, "privileged_access.expired")
    assert (event["actor_type"], event["target_id"], event["details"]["was"]) == ("system", old, "pending")


@pytest.mark.parametrize("person", ["invited", "suspended", "offboarded"])
def test_only_active_employees_can_ask(api, keycloak, co, person) -> None:
    assert ask(api, co, person).status_code == 403


def test_a_platform_administrator_has_no_part_in_it(api, keycloak, tenants) -> None:
    platform = bearer(tenants.platform_admin_sub)
    body = {"role": "hr_manager", "duration_minutes": 30, "reason": REASON}
    assert api.client.post(MINE, json=body, headers=platform).status_code == 403
    assert api.client.get(ADMIN, headers=platform).status_code == 403
    assert api.client.get(ACTIVITY, headers=platform).status_code == 403


# ------------------------------------------------------------------ lists


def test_my_list_shows_only_my_requests_with_their_real_status(api, keycloak, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        old = seed_access_request(conn, co, "employee", shape="stale_pending")
        seed_access_request(conn, co, "it_admin", shape="pending", role="hr_manager")

    mine = api.client.get(MINE, headers=as_(co, "employee")).json()

    ids = {item["id"] for item in mine}
    assert str(old) in ids and str(co.access_requests["it_admin"]) not in ids
    listed = next(item for item in mine if item["id"] == str(old))
    assert listed["status"] == "expired"  # what it IS, by the database clock ...
    assert stored(superuser_engine, old)["status"] == "pending"  # ... although reading wrote nothing


def test_the_administrator_list_shows_open_requests_and_running_grants(api, keycloak, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        pending = seed_access_request(conn, co, "employee", shape="pending")
        running = seed_access_request(conn, co, "it_admin", shape="running", role="hr_manager")
        over = seed_access_request(conn, co, "hr_manager", shape="over", role="it_admin")

    open_now = {i["id"]: i for i in api.client.get(ADMIN, headers=as_(co, "company_admin")).json()}
    everything = {
        i["id"]: i for i in api.client.get(f"{ADMIN}?state=all", headers=as_(co, "company_admin")).json()
    }

    assert set(open_now) == {str(pending), str(running)}
    assert open_now[str(running)]["status"] == "approved" and 0 < open_now[str(running)]["seconds_left"] <= 3300
    assert open_now[str(running)]["decided_by_name"] == "Company Admin " + co.slug.split("-")[0].title()
    assert everything[str(over)]["status"] == "expired" and everything[str(over)]["seconds_left"] is None
    for person in ("hr_manager", "it_admin", "employee"):
        assert api.client.get(ADMIN, headers=as_(co, person)).status_code == 403, person


# ------------------------------------------------------------------ approving


def test_an_approved_role_counts_at_once_and_every_action_names_the_grant(
    api, keycloak, co, superuser_engine
) -> None:
    request_id = ask(api, co, "employee", "hr_manager", 60).json()["id"]
    assert new_hire(api, co, "employee").status_code == 403

    approved = decide(api, co, request_id, "approve")

    assert approved.status_code == 200, approved.text
    body = approved.json()
    assert body["status"] == "approved" and 3590 <= body["seconds_left"] <= 3600
    row = stored(superuser_engine, request_id)
    assert row["decided_by_employee_id"] == co.employees["company_admin"].id
    assert row["window"].total_seconds() == 3600  # expires_at = decided_at + 60 minutes, by the database
    (event,) = audit(superuser_engine, co, "privileged_access.approved")
    assert event["actor_id"] == co.employees["company_admin"].id and event["details"]["role"] == "hr_manager"

    me = api.client.get("/api/v1/me", headers=as_(co, "employee")).json()
    assert me["roles"] == []  # standing roles are unchanged ...
    assert [(e["access_request_id"], e["role"]) for e in me["elevations"]] == [(request_id, "hr_manager")]
    assert "employee:create" in me["permissions"]  # ... the temporary one is simply added
    created = new_hire(api, co, "employee")
    assert created.status_code == 201, created.text
    (hire,) = audit(superuser_engine, co, "employee.created")
    assert hire["details"]["elevation"] == tag(request_id, "hr_manager", "employee:create")
    assert keycloak.operations() == ["create_user", "add_organization_member"]  # the new hire only


def test_approval_needs_a_recent_passkey_sign_in(api, keycloak, co, superuser_engine) -> None:
    request_id = ask(api, co, "employee").json()["id"]

    response = decide(api, co, request_id, "approve", headers=stale(co, "company_admin"))

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith(STEP_UP)
    assert stored(superuser_engine, request_id)["status"] == "pending"
    assert audit(superuser_engine, co, "privileged_access.approved") == []
    # Rejecting and revoking LOWER access: no step-up needed for them.
    assert decide(api, co, request_id, "reject", headers=stale(co, "company_admin")).status_code == 200


def test_nobody_decides_their_own_request(api, keycloak, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:  # the API refuses an admin's own request earlier (it adds nothing)
        own = seed_access_request(conn, co, "company_admin", shape="pending")

    for action in ("approve", "reject"):
        assert decide(api, co, own, action).status_code == 403, action
    assert stored(superuser_engine, own)["status"] == "pending"
    denials = audit(superuser_engine, co, "authz.denied")
    assert [d["reason"] for d in denials] == ["rule_pam_self_approval"] * 2
    assert {d["details"]["target_id"] for d in denials} == {str(own)}


def test_nobody_revokes_their_own_grant_as_administrator(api, keycloak, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        # (decided by someone else: the database refuses a self-decided row even from the superuser)
        own = seed_access_request(conn, co, "company_admin", shape="running", decider="hr_manager")

    assert decide(api, co, own, "revoke").status_code == 403
    assert stored(superuser_engine, own)["status"] == "approved"
    assert [d["reason"] for d in audit(superuser_engine, co, "authz.denied")] == ["rule_pam_self_revoke"]


def test_only_company_administrators_decide_not_even_a_temporary_role(api, keycloak, co, superuser_engine) -> None:
    pending = ask(api, co, "hr_manager", "it_admin").json()["id"]
    with superuser_engine.begin() as conn:
        seed_access_request(conn, co, "employee", shape="running", role="hr_manager")

    for person in ("hr_manager", "it_admin", "employee"):  # "employee" holds hr_manager temporarily
        for action in ("approve", "reject", "revoke"):
            assert decide(api, co, pending, action, actor=person).status_code == 403, (person, action)
    assert stored(superuser_engine, pending)["status"] == "pending"


def test_a_request_older_than_24_hours_cannot_be_approved(api, keycloak, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        old = seed_access_request(conn, co, "employee", shape="stale_pending")

    response = decide(api, co, old, "approve")

    assert (response.status_code, response.json()["detail"]) == (409, "access_request_expired")
    assert stored(superuser_engine, old)["status"] == "expired"  # recorded, even though the answer is 409
    assert can_read_roles(api, co, "employee") == 403


def test_a_decision_is_made_once(api, keycloak, co) -> None:
    request_id = granted(api, co, "employee")
    for action in ("approve", "reject"):
        response = decide(api, co, request_id, action)
        assert (response.status_code, response.json()["detail"]) == (409, "access_request_not_pending"), action


def test_approval_is_refused_once_the_role_was_given_permanently(api, keycloak, co, superuser_engine) -> None:
    request_id = ask(api, co, "employee", "it_admin").json()["id"]
    with superuser_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'it_admin', :by)"
            ),
            {"c": co.id, "e": co.employees["employee"].id, "by": co.employees["company_admin"].keycloak_user_id},
        )

    response = decide(api, co, request_id, "approve")

    assert (response.status_code, response.json()["detail"]) == (409, "access_already_covered")


def test_rejecting_grants_nothing(api, keycloak, co, superuser_engine) -> None:
    request_id = ask(api, co, "employee").json()["id"]

    response = decide(api, co, request_id, "reject")

    assert (response.status_code, response.json()["status"]) == (200, "rejected")
    assert response.json()["decided_by_name"] is not None
    assert can_read_roles(api, co, "employee") == 403
    assert len(audit(superuser_engine, co, "privileged_access.rejected")) == 1


# ------------------------------------------------------------------ revoking and ending early


def test_a_revoked_grant_stops_on_the_very_next_request(api, keycloak, co, superuser_engine) -> None:
    request_id = granted(api, co, "employee", "it_admin")
    assert can_read_roles(api, co, "employee") == 200

    revoked = decide(api, co, request_id, "revoke")

    assert (revoked.status_code, revoked.json()["status"], revoked.json()["close_reason"]) == (
        200, "revoked", "administrator"
    )  # fmt: skip
    assert can_read_roles(api, co, "employee") == 403
    assert api.client.get("/api/v1/me", headers=as_(co, "employee")).json()["elevations"] == []
    row = stored(superuser_engine, request_id)
    assert row["closed_by_employee_id"] == co.employees["company_admin"].id
    (event,) = audit(superuser_engine, co, "privileged_access.revoked")
    assert event["details"]["reason"] == "administrator"
    assert keycloak.calls == []  # the role never was in a token: nothing to change in Keycloak


def test_only_a_running_grant_can_be_revoked(api, keycloak, co, superuser_engine) -> None:
    pending = ask(api, co, "employee").json()["id"]
    with superuser_engine.begin() as conn:
        over = seed_access_request(conn, co, "it_admin", shape="over", role="hr_manager")

    not_running = decide(api, co, pending, "revoke")
    expired = decide(api, co, over, "revoke")

    assert (not_running.status_code, not_running.json()["detail"]) == (409, "access_not_running")
    assert (expired.status_code, expired.json()["detail"]) == (409, "access_request_expired")
    assert stored(superuser_engine, over)["status"] == "expired"


def test_the_requester_withdraws_a_request_or_ends_a_grant_early(api, keycloak, co, superuser_engine) -> None:
    pending = ask(api, co, "employee").json()["id"]

    withdrawn = api.client.post(f"{MINE}/{pending}/cancel", headers=as_(co, "employee"))
    again = api.client.post(f"{MINE}/{pending}/cancel", headers=as_(co, "employee"))

    assert (withdrawn.json()["status"], withdrawn.json()["close_reason"]) == ("cancelled", "requester")
    assert (again.status_code, again.json()["status"]) == (200, "cancelled")
    assert len(audit(superuser_engine, co, "privileged_access.cancelled")) == 1  # the repeat changed nothing

    running = granted(api, co, "employee", "it_admin")
    assert can_read_roles(api, co, "employee") == 200
    ended = api.client.post(f"{MINE}/{running}/cancel", headers=as_(co, "employee"))
    assert (ended.json()["status"], ended.json()["close_reason"]) == ("revoked", "requester")
    assert can_read_roles(api, co, "employee") == 403
    assert stored(superuser_engine, running)["closed_by_employee_id"] == co.employees["employee"].id


def test_nobody_withdraws_or_ends_someone_elses_request(api, keycloak, co, superuser_engine) -> None:
    request_id = ask(api, co, "employee").json()["id"]
    for person in ("it_admin", "company_admin"):
        assert api.client.post(f"{MINE}/{request_id}/cancel", headers=as_(co, person)).status_code == 404
    assert stored(superuser_engine, request_id)["status"] == "pending"


# ------------------------------------------------------------------ expiry: the database clock, no job


def test_a_grant_stops_counting_when_its_time_is_over_without_any_job(api, keycloak, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:  # approved 15 minutes ago minus 3 seconds: 3 seconds left
        request_id = uuid.uuid4()
        conn.execute(
            text(
                "INSERT INTO accesshub.privileged_access_requests (id, company_id, employee_id, role,"
                " duration_minutes, reason, status, requested_at, decided_by_employee_id, decided_at, expires_at)"
                " VALUES (:i, :c, :e, 'it_admin', 15, :why, 'approved', now() - interval '16 minutes', :a,"
                " now() - interval '15 minutes' + interval '3 seconds', now() + interval '3 seconds')"
            ),
            {"i": request_id, "c": co.id, "e": co.employees["employee"].id, "why": REASON,
             "a": co.employees["company_admin"].id},
        )  # fmt: skip
    assert can_read_roles(api, co, "employee") == 200
    seconds_left = api.client.get("/api/v1/me", headers=as_(co, "employee")).json()["elevations"][0]["seconds_left"]
    assert 0 < seconds_left <= 3

    time.sleep(seconds_left + 1)

    assert can_read_roles(api, co, "employee") == 403  # the very next request: gone
    assert api.client.get("/api/v1/me", headers=as_(co, "employee")).json()["elevations"] == []
    assert stored(superuser_engine, request_id)["status"] == "approved"  # nothing ran in between to close it
    listed = api.client.get(f"{ADMIN}?state=all", headers=as_(co, "company_admin")).json()
    assert next(i for i in listed if i["id"] == str(request_id))["status"] == "expired"


def test_a_grant_whose_time_is_over_gives_nothing(api, keycloak, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        seed_access_request(conn, co, "employee", shape="over", role="it_admin")

    assert can_read_roles(api, co, "employee") == 403
    assert api.client.get("/api/v1/me", headers=as_(co, "employee")).json()["elevations"] == []


# ------------------------------------------------------------------ attribution


def test_actions_allowed_only_by_the_temporary_role_name_it_and_standing_ones_do_not(
    api, keycloak, co, superuser_engine
) -> None:
    """Standing it_admin + temporary hr_manager: suspending is allowed by it_admin (no tag); creating an
    employee only by hr_manager (tagged)."""
    request_id = granted(api, co, "it_admin", "hr_manager")

    suspended = api.client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/suspend", headers=as_(co, "it_admin")
    )
    created = new_hire(api, co, "it_admin")

    assert (suspended.status_code, created.status_code) == (200, 201)
    (suspension,) = audit(superuser_engine, co, "employee.suspended")
    (hire,) = audit(superuser_engine, co, "employee.created")
    assert "elevation" not in suspension["details"]
    assert hire["details"]["elevation"] == tag(request_id, "hr_manager", "employee:create")


def test_a_temporary_it_admin_suspension_is_attributed_to_the_grant(api, keycloak, co, superuser_engine) -> None:
    request_id = granted(api, co, "employee", "it_admin")

    response = api.client.post(
        f"/api/v1/employees/{co.employees['hr_manager'].id}/suspend", headers=as_(co, "employee")
    )

    assert response.status_code == 200, response.text
    (event,) = audit(superuser_engine, co, "employee.suspended")
    assert event["details"]["elevation"] == tag(request_id, "it_admin", "employee:suspend")


def test_a_refused_attempt_under_a_temporary_role_is_attributed_too(api, keycloak, co, superuser_engine) -> None:
    request_id = granted(api, co, "employee", "hr_manager")

    response = api.client.post(
        f"/api/v1/employees/{co.employees['company_admin'].id}/suspend", headers=as_(co, "employee")
    )

    assert response.status_code == 403  # R3: only a company admin may act on a company admin
    (denial,) = [d for d in audit(superuser_engine, co, "authz.denied") if d["reason"] == "rule_r3_company_admin_target"]
    assert denial["details"]["elevation"] == tag(request_id, "hr_manager", "employee:suspend")


def test_a_temporary_it_admin_still_needs_a_fresh_sign_in_for_the_passkey_reset(
    api, keycloak, mail, co, superuser_engine
) -> None:
    granted(api, co, "employee", "it_admin")
    target = co.employees["hr_manager"].id

    response = api.client.post(
        f"/api/v1/employees/{target}/passkeys/reset", json=RESET_BODY, headers=stale(co, "employee")
    )

    assert response.status_code == 401 and response.headers["WWW-Authenticate"].startswith(STEP_UP)
    assert mail.sent == []


def test_reads_that_only_a_temporary_role_allows_are_recorded_under_that_grant(
    api, keycloak, co, superuser_engine
) -> None:
    """Review F2: what a temporary role lets someone SEE is a privileged action too - full records of people
    the directory hides, roles, invitations. One audit event per read, naming the exact grant."""
    request_id = granted(api, co, "employee", "hr_manager")
    suspended, invited = co.employees["suspended"].id, co.employees["invited"].id
    reads = {
        "employee.listed": "/api/v1/employees",
        "employee.viewed": f"/api/v1/employees/{suspended}",  # the directory alone would answer 404
        "role.listed": f"/api/v1/employees/{suspended}/roles",
        "invitation.listed": f"/api/v1/employees/{invited}/invitations",
    }
    permission = {  # the exact permission the grant gave for each read (Phase 7 tag)
        "employee.listed": "employee:read",
        "employee.viewed": "employee:read",
        "role.listed": "role:read",
        "invitation.listed": "employee:invite",
    }

    for path in reads.values():
        assert api.client.get(path, headers=as_(co, "employee")).status_code == 200, path

    for action in reads:
        (event,) = audit(superuser_engine, co, action)
        assert (event["actor_id"], event["outcome"]) == (co.employees["employee"].id, "success"), action
        assert event["details"]["elevation"] == tag(request_id, "hr_manager", permission[action]), action
    assert audit(superuser_engine, co, "employee.viewed")[0]["target_id"] == suspended
    activity = api.client.get(f"{ACTIVITY}?access_request_id={request_id}", headers=as_(co, "company_admin"))
    assert set(reads) <= {e["action"] for e in activity.json()}


def test_a_temporary_it_admin_reading_someones_passkeys_is_recorded(api, keycloak, co, superuser_engine) -> None:
    request_id = granted(api, co, "employee", "it_admin")
    target = co.employees["hr_manager"].id

    response = api.client.get(f"/api/v1/employees/{target}/passkeys", headers=as_(co, "employee"))

    assert response.status_code == 200, response.text
    (event,) = audit(superuser_engine, co, "credential.listed")
    assert (event["target_id"], event["details"]["elevation"]) == (target, tag(request_id, "it_admin", "credential:read"))


def test_reads_under_standing_roles_or_the_baseline_are_not_recorded(api, keycloak, co, superuser_engine) -> None:
    """Unchanged since before Phase 6: only reads that a TEMPORARY role allows write an event."""
    suspended, invited = co.employees["suspended"].id, co.employees["invited"].id
    standing = [
        "/api/v1/employees",
        f"/api/v1/employees/{suspended}",
        f"/api/v1/employees/{suspended}/roles",
        f"/api/v1/employees/{invited}/invitations",
    ]
    for path in standing:
        assert api.client.get(path, headers=as_(co, "hr_manager")).status_code == 200, path
    assert api.client.get(f"/api/v1/employees/{suspended}/passkeys", headers=as_(co, "it_admin")).status_code == 200
    for path in ("/api/v1/employees", f"/api/v1/employees/{co.employees['hr_manager'].id}"):  # the directory
        assert api.client.get(path, headers=as_(co, "employee")).status_code == 200, path

    assert [a for a in READ_ACTIONS if audit(superuser_engine, co, a)] == []


# ------------------------------------------------------------------ E6: privileged activity


def test_the_privileged_activity_list_shows_the_lifecycle_and_what_was_done(
    api, keycloak, co, superuser_engine
) -> None:
    request_id = granted(api, co, "employee", "hr_manager")
    new_hire(api, co, "employee")
    decide(api, co, request_id, "revoke")
    other = ask(api, co, "it_admin", "hr_manager").json()["id"]

    everything = api.client.get(ACTIVITY, headers=as_(co, "company_admin")).json()
    one = api.client.get(f"{ACTIVITY}?access_request_id={request_id}", headers=as_(co, "company_admin")).json()

    assert [e["action"] for e in one] == [
        "privileged_access.revoked",
        "employee.created",
        "privileged_access.approved",
        "privileged_access.requested",
    ]  # newest first
    hire = one[1]
    assert hire["under_temporary_role"] and hire["access_request_id"] == request_id and hire["role"] == "hr_manager"
    assert hire["actor_id"] == str(co.employees["employee"].id) and hire["actor_name"].startswith("Employee")
    assert all(e["access_request_id"] == request_id for e in one)
    assert {e["access_request_id"] for e in everything} >= {request_id, other}
    assert "details" not in hire  # a curated view, not the raw audit record


def test_only_company_administrators_see_privileged_activity(api, keycloak, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        seed_access_request(conn, co, "employee", shape="running", role="hr_manager")
    for person in ("hr_manager", "it_admin", "employee"):  # "employee" holds hr_manager temporarily
        assert api.client.get(ACTIVITY, headers=as_(co, person)).status_code == 403, person


def test_privileged_activity_never_shows_another_company(api, keycloak, co, beta, superuser_engine) -> None:
    beta_request = granted(api, beta, "employee", "it_admin")
    ask(api, co, "employee")

    ours = api.client.get(ACTIVITY, headers=as_(co, "company_admin")).json()
    theirs = api.client.get(f"{ACTIVITY}?access_request_id={beta_request}", headers=as_(co, "company_admin")).json()

    beta_people = {str(e.id) for e in beta.employees.values()}
    assert ours and not ({e["actor_id"] for e in ours} & beta_people)
    assert beta_request not in {e["access_request_id"] for e in ours}
    assert theirs == []


def test_an_expiry_noticed_under_someone_elses_temporary_role_is_not_attributed_to_it(
    api, keycloak, co, superuser_engine
) -> None:
    """Review F1: the system records an expiry; no grant authorised it, so it carries no elevation tag - even
    when the API request that noticed it ran under another person's temporary role."""
    hr_grant = granted(api, co, "employee", "hr_manager")
    with superuser_engine.begin() as conn:
        over = seed_access_request(conn, co, "it_admin", shape="over", role="hr_manager")

    response = api.client.post(
        f"/api/v1/employees/{co.employees['it_admin'].id}/suspend", headers=as_(co, "employee")
    )

    assert response.status_code == 200, response.text
    (expiry,) = audit(superuser_engine, co, "privileged_access.expired")
    assert (expiry["target_id"], expiry["actor_type"]) == (over, "system")
    assert "elevation" not in expiry["details"]
    (suspension,) = audit(superuser_engine, co, "employee.suspended")
    assert suspension["details"]["elevation"] == tag(hr_grant, "hr_manager", "employee:suspend")  # what the person did: tagged
    view = api.client.get(f"{ACTIVITY}?access_request_id={over}", headers=as_(co, "company_admin")).json()
    (entry,) = [e for e in view if e["action"] == "privileged_access.expired"]
    assert (entry["access_request_id"], entry["role"], entry["under_temporary_role"]) == (
        str(over), "hr_manager", False
    )  # fmt: skip


def test_a_lifecycle_event_done_under_another_grant_names_both_requests(api, keycloak, co, superuser_engine) -> None:
    """Review F1: a temporary HR manager suspends someone, which ends THAT person's grant. The event is
    attributed to the HR manager's grant, and still says which request it ended."""
    hr_grant = granted(api, co, "employee", "hr_manager")
    with superuser_engine.begin() as conn:
        theirs = seed_access_request(conn, co, "it_admin", shape="running", role="hr_manager")

    response = api.client.post(
        f"/api/v1/employees/{co.employees['it_admin'].id}/suspend", headers=as_(co, "employee")
    )

    assert response.status_code == 200, response.text
    (ended,) = audit(superuser_engine, co, "privileged_access.revoked")
    assert ended["target_id"] == theirs and ended["details"]["elevation"] == tag(hr_grant, "hr_manager", "employee:suspend")
    for request_id in (hr_grant, theirs):  # found under either request
        view = api.client.get(f"{ACTIVITY}?access_request_id={request_id}", headers=as_(co, "company_admin")).json()
        (entry,) = [e for e in view if e["action"] == "privileged_access.revoked"]
        assert entry["under_temporary_role"] and (entry["access_request_id"], entry["role"]) == (hr_grant, "hr_manager")
        assert (entry["target_type"], entry["target_id"]) == ("privileged_access_request", str(theirs))


# ------------------------------------------------------------------ suspension, offboarding, reset, company


def test_suspending_the_requester_ends_the_grant_and_cancels_pending_requests(
    api, keycloak, co, superuser_engine
) -> None:
    running = granted(api, co, "employee", "it_admin")
    pending = ask(api, co, "it_admin", "hr_manager").json()["id"]
    hr = as_(co, "hr_manager")

    for person in ("employee", "it_admin"):
        assert api.client.post(f"/api/v1/employees/{co.employees[person].id}/suspend", headers=hr).status_code == 200
    api.client.post(f"/api/v1/employees/{co.employees['employee'].id}/reactivate", headers=hr)

    assert (stored(superuser_engine, running)["status"], stored(superuser_engine, running)["close_reason"]) == (
        "revoked", "employee_suspended"
    )  # fmt: skip
    assert stored(superuser_engine, running)["closed_by_employee_id"] == co.employees["hr_manager"].id
    assert (stored(superuser_engine, pending)["status"], stored(superuser_engine, pending)["close_reason"]) == (
        "cancelled", "employee_suspended"
    )  # fmt: skip
    assert can_read_roles(api, co, "employee") == 403  # reactivated: the grant does NOT come back
    revoked = audit(superuser_engine, co, "privileged_access.revoked")
    cancelled = audit(superuser_engine, co, "privileged_access.cancelled")
    assert [e["details"]["reason"] for e in revoked + cancelled] == ["employee_suspended"] * 2


def test_offboarding_ends_the_grant(api, keycloak, co, superuser_engine) -> None:
    running = granted(api, co, "employee", "hr_manager")

    response = api.client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/offboard", headers=as_(co, "company_admin")
    )

    assert response.status_code == 200, response.text
    row = stored(superuser_engine, running)
    assert (row["status"], row["close_reason"]) == ("revoked", "employee_offboarded")


def test_the_it_passkey_reset_ends_the_grant(api, keycloak, mail, co, superuser_engine) -> None:
    running = granted(api, co, "employee", "hr_manager")

    response = api.client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/passkeys/reset", json=RESET_BODY, headers=as_(co, "it_admin")
    )

    assert response.status_code == 200, response.text
    row = stored(superuser_engine, running)
    assert (row["status"], row["close_reason"], row["closed_by_employee_id"]) == (
        "revoked", "passkeys_reset", co.employees["it_admin"].id
    )  # fmt: skip


def test_a_reset_whose_notice_e_mail_fails_still_ends_the_grant(
    api, keycloak, co, superuser_engine, monkeypatch
) -> None:
    """Review F4: when the notice e-mail fails, the reset's database part is undone - but Keycloak has already
    locked the person out, so their temporary role is ended anyway, in a transaction of its own."""
    running = granted(api, co, "employee", "hr_manager")
    monkeypatch.setattr(api.app.state, "mailer", MailerFailingAfter(ok=1))  # the invitation goes, the notice not

    response = api.client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/passkeys/reset", json=RESET_BODY, headers=as_(co, "it_admin")
    )

    assert response.status_code == 503
    assert employee_status(superuser_engine, co.employees["employee"].id) == "active"  # the reset was undone
    row = stored(superuser_engine, running)
    assert (row["status"], row["close_reason"], row["closed_by_employee_id"]) == (
        "revoked", "passkeys_reset", co.employees["it_admin"].id
    )  # fmt: skip
    (ended,) = audit(superuser_engine, co, "privileged_access.revoked")
    assert ended["details"]["reason"] == "passkeys_reset"
    assert can_read_roles(api, co, "employee") == 403  # the temporary role no longer counts


def test_a_failed_suspension_changes_no_grant(api, keycloak, co, superuser_engine) -> None:
    running = granted(api, co, "employee", "it_admin")
    keycloak.fail_on = {"set_user_enabled"}

    response = api.client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/suspend", headers=as_(co, "hr_manager")
    )

    assert response.status_code == 503
    assert stored(superuser_engine, running)["status"] == "approved"  # the whole change was rolled back


def test_suspending_the_company_closes_every_open_request(api, keycloak, co, tenants, superuser_engine) -> None:
    running = granted(api, co, "employee", "it_admin")
    pending = ask(api, co, "it_admin", "hr_manager").json()["id"]

    response = api.client.patch(
        f"/api/v1/platform/companies/{co.id}", json={"status": "suspended"}, headers=bearer(tenants.platform_admin_sub)
    )

    assert response.status_code == 200, response.text
    for request_id, status in ((running, "revoked"), (pending, "cancelled")):
        row = stored(superuser_engine, request_id)
        assert (row["status"], row["close_reason"], row["closed_by_employee_id"]) == (
            status, "company_suspended", None
        )  # fmt: skip
    events = audit(superuser_engine, co, "privileged_access.revoked") + audit(
        superuser_engine, co, "privileged_access.cancelled"
    )
    assert {e["actor_type"] for e in events} == {"platform_admin"}


# ------------------------------------------------------------------ Keycloak is never involved


def test_the_whole_workflow_never_calls_keycloak(api, keycloak, co) -> None:
    request_id = granted(api, co, "employee", "hr_manager")
    api.client.get(MINE, headers=as_(co, "employee"))
    api.client.get(ADMIN, headers=as_(co, "company_admin"))
    api.client.get(ACTIVITY, headers=as_(co, "company_admin"))
    decide(api, co, request_id, "revoke")
    second = ask(api, co, "employee", "it_admin").json()["id"]
    decide(api, co, second, "reject")

    assert keycloak.calls == []
