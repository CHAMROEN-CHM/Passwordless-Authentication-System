"""Phase 6, end to end (basic PAM, ADR-0009): Bob, an ordinary employee, asks in the portal to be an HR manager for 15
minutes. Dana, the company administrator, approves it in the admin console - only after a fresh passkey sign-in
(step-up). Bob uses the role to add an employee: the audit log names the exact request that allowed it. Dana ends the
role early, and Bob's very next attempt is refused. Finally a grant runs out by the DATABASE clock while Bob is using the
console: his next attempt is refused although nothing ever wrote "expired" - no background job is involved.

Everything a person does happens in a real browser with a virtual passkey. The test checks what each person sees AND
what really happened: the request row (every time written by the database clock), the audit events and Keycloak (which
the workflow never touches). Two things are done test-side, as in tests/e2e_portal/test_portal_passkeys.py:
* the FIRST approval is answered with the backend's step-up challenge by a Playwright route (a really stale sign-in needs
  a 5-minute wait); the backend's own step-up check is covered in tests/integration/test_api_privileged_access.py.
  What follows is real: "Confirm with your passkey" is a new passkey ceremony at the real Keycloak (max_age=0).
* the grant that runs out is inserted by the database superuser - approved 14.5 minutes ago for 15 minutes, the exact
  shape the API writes - because waiting 15 minutes is not practical.
Nothing secret is printed: failure messages name places and states, never a token or a secret.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import text

from tests.e2e_phase5.journey import (
    add_employee,
    invitation_token,
    notice,
    send_invitation,
    sign_in_to_console,
)
from tests.e2e_phase6.journey import (
    activity,
    approve,
    ask_for_access,
    badge,
    console_link,
    my_open_request,
    my_running_role,
    open_temporary_access,
    refresh_requests,
    revoke,
    running_now,
    sees_refusal,
    try_to_add,
    waiting,
)
from tests.e2e_portal.journey import accept_invitation, register_from_setup_mail, sign_in_from_start_page
from tests.e2e_portal.support import API, PORTAL, UI_TIMEOUT_MS, assert_clean_browser, wait_for

pytestmark = pytest.mark.portal_e2e

STEP_UP_CHALLENGE = 'Bearer error="insufficient_user_authentication", error_description="A recent sign-in is required", max_age=300'
REASON = "E2E payroll correction INC-6"


# ------------------------------------------------------------------------------------------------ helpers


def one(database, sql: str, **params: Any) -> dict[str, Any]:
    with database.superuser.connect() as conn:
        return dict(conn.execute(text(sql), params).mappings().one())


def requests_of(database, employee_id: uuid.UUID) -> list[dict[str, Any]]:
    with database.superuser.connect() as conn:
        return [
            dict(row)
            for row in conn.execute(
                text(
                    "SELECT id, role, duration_minutes, reason, status, decided_by_employee_id, decided_at, expires_at,"
                    " closed_by_employee_id, closed_at, close_reason FROM accesshub.privileged_access_requests"
                    " WHERE employee_id = :e ORDER BY requested_at"
                ),
                {"e": employee_id},
            ).mappings()
        ]


def events(database, company_id: uuid.UUID, action: str) -> list[dict[str, Any]]:
    with database.superuser.connect() as conn:
        return [
            dict(row)
            for row in conn.execute(
                text(
                    "SELECT actor_id, target_id, outcome, reason, details FROM accesshub.audit_events"
                    " WHERE company_id = :c AND action = :a ORDER BY occurred_at"
                ),
                {"c": company_id, "a": action},
            ).mappings()
        ]


def client_roles(realm, keycloak_user_id: uuid.UUID) -> dict[str, Any]:
    return realm.api.get(f"/users/{keycloak_user_id}/role-mappings").get("clientMappings") or {}


def answer_step_up_once(page, url: str) -> None:
    def ask_for_a_fresh_sign_in(route) -> None:
        route.fulfill(
            status=401,
            headers={
                "WWW-Authenticate": STEP_UP_CHALLENGE,
                "Access-Control-Allow-Origin": PORTAL,
                "Access-Control-Expose-Headers": "WWW-Authenticate",
            },
            json={"detail": "A recent sign-in is required"},
        )

    page.route(url, ask_for_a_fresh_sign_in, times=1)


# --------------------------------------------------------------------------------------------- the journey


def test_bob_gets_a_temporary_hr_manager_role_uses_it_and_loses_it(
    realm, api, company, people, mailpit, database
):
    admin, company_id = company.admin, company.company_id

    # 1. Dana (company administrator) adds Bob and invites him; Bob onboards with his passkey - no role at all.
    sign_in_to_console(admin)
    bob_email = f"e2e-bob-{uuid.uuid4().hex[:12]}@test.accesshub.invalid"
    mailpit.watch(bob_email)
    add_employee(admin, first_name="Bob", last_name="Example", email=bob_email)
    send_invitation(admin)
    bob = people()
    accept_invitation(bob, invitation_token(mailpit, bob_email))
    register_from_setup_mail(bob, mailpit, SimpleNamespace(email=bob_email))
    sign_in_from_start_page(bob)
    bob.expect_heading("Your account")
    bob.page.get_by_text(bob_email, exact=True).wait_for(timeout=UI_TIMEOUT_MS)
    bob_row = one(
        database, "SELECT id, keycloak_user_id, status FROM accesshub.employees WHERE email = :e", e=bob_email
    )
    bob_id, bob_sub = bob_row["id"], bob_row["keycloak_user_id"]
    assert bob_row["status"] == "active"
    assert console_link(bob).count() == 0  # an ordinary employee: no console
    keycloak_before = client_roles(realm, bob_sub)

    # 2. Bob asks for HR manager, 15 minutes, with a reason. Nothing changes until it is approved.
    open_temporary_access(bob)
    ask_for_access(bob, role="hr_manager", minutes=15, reason=REASON)
    assert "Waiting for approval" in my_open_request(bob).inner_text()
    (asked,) = requests_of(database, bob_id)
    request_id = asked["id"]
    assert (asked["role"], asked["duration_minutes"], asked["reason"], asked["status"]) == (
        "hr_manager", 15, REASON, "pending"
    )  # fmt: skip
    assert asked["decided_at"] is None and asked["expires_at"] is None
    (requested,) = events(database, company_id, "privileged_access.requested")
    assert requested["actor_id"] == bob_id and requested["target_id"] == request_id
    assert console_link(bob).count() == 0 and badge(bob).count() == 0

    # 3. Dana sees it in the console and approves - the backend first asks for a fresh passkey sign-in (step-up).
    refresh_requests(admin)
    waiting(admin).get_by_text("Bob Example").wait_for(timeout=UI_TIMEOUT_MS)
    assert REASON in waiting(admin).inner_text()
    approve_url = f"{API}/api/v1/privileged-access-requests/{request_id}/approve"
    answer_step_up_once(admin.page, approve_url)
    approve(admin, "Bob Example")
    admin.page.get_by_role("alert").get_by_text("Please confirm it's you").wait_for(timeout=UI_TIMEOUT_MS)
    admin.page.unroute(approve_url)
    assert requests_of(database, bob_id)[0]["status"] == "pending"  # the refused attempt changed nothing

    admin.sign_in_with_portal_button(
        "Confirm with your passkey"
    )  # a NEW passkey ceremony at the real Keycloak
    admin.expect_heading("Admin console")
    waiting(admin).get_by_text("Bob Example").wait_for(timeout=UI_TIMEOUT_MS)
    approve(admin, "Bob Example")
    notice(admin, "Temporary role approved")

    (granted,) = requests_of(database, bob_id)
    assert granted["status"] == "approved" and granted["decided_by_employee_id"] == company.admin_employee_id
    assert granted["expires_at"] - granted["decided_at"] == timedelta(
        minutes=15
    )  # the database's clock and window
    (approved,) = events(database, company_id, "privileged_access.approved")
    assert approved["actor_id"] == company.admin_employee_id and approved["target_id"] == request_id

    # 4. Bob checks again: the role runs - the header says so, and the console link appears.
    bob.click("Check again")
    my_running_role(bob).wait_for(timeout=UI_TIMEOUT_MS)
    assert "Approved by Dana Admin" in my_running_role(bob).inner_text()
    badge(bob).wait_for(timeout=UI_TIMEOUT_MS)
    console_link(bob).click(timeout=UI_TIMEOUT_MS)
    bob.expect_heading("Admin console")
    bob.page.get_by_role("list", name="Employees").wait_for(timeout=UI_TIMEOUT_MS)
    assert bob.page.get_by_role("heading", name="Temporary access").count() == 0  # deciding is not his

    # 5. ... and adds an employee with it: the audit event names the exact approved request.
    erin_email = f"e2e-erin-{uuid.uuid4().hex[:12]}@test.accesshub.invalid"
    add_employee(bob, first_name="Erin", last_name="Example", email=erin_email)
    erin = one(database, "SELECT id FROM accesshub.employees WHERE email = :e", e=erin_email)
    (created,) = [e for e in events(database, company_id, "employee.created") if e["target_id"] == erin["id"]]
    assert created["actor_id"] == bob_id
    # Phase 7 (ADR-0017 Decision G): the tag also names the exact permission the route checked.
    assert created["details"]["elevation"] == {
        "access_request_id": str(request_id),
        "role": "hr_manager",
        "permission": "employee:create",
    }

    # 6. Dana sees the running role and, in the read-only activity list, what Bob did with it.
    refresh_requests(admin)
    running_now(admin).get_by_text("Bob Example").wait_for(timeout=UI_TIMEOUT_MS)
    entries = activity(admin).get_by_role("listitem")
    done = [entries.nth(i).inner_text() for i in range(entries.count())]
    (with_role,) = [entry for entry in done if entry.startswith("employee.created")]
    assert "By Bob Example" in with_role and "With a temporary role: HR manager" in with_role
    assert f"Request {str(request_id)[:8].upper()}" in with_role

    # 7. Dana ends it early. Bob's very next attempt is refused - and attributed to nothing.
    revoke(admin, "Bob Example")
    (ended,) = requests_of(database, bob_id)
    assert (ended["status"], ended["close_reason"], ended["closed_by_employee_id"]) == (
        "revoked", "administrator", company.admin_employee_id
    )  # fmt: skip
    finn_email = f"e2e-finn-{uuid.uuid4().hex[:12]}@test.accesshub.invalid"
    try_to_add(bob, "Finn", finn_email)
    # "You can't do this", or already "Access denied" (the console re-checks /me after a refusal).
    sees_refusal(bob)
    with database.superuser.connect() as conn:
        assert (
            conn.execute(
                text("SELECT count(*) FROM accesshub.employees WHERE email = :e"), {"e": finn_email}
            ).scalar_one()
            == 0
        )
    # (The console then reloads the selected employee's details - refused too, as employee:invite.)
    denied = [e for e in events(database, company_id, "authz.denied") if e["actor_id"] == bob_id]
    (refused,) = [e for e in denied if e["reason"] == "missing_permission:employee:create"]
    assert "elevation" not in refused["details"]  # attributed to no grant: none is running
    assert all("elevation" not in e["details"] for e in denied)
    assert wait_for(lambda: badge(bob).count() == 0), (
        "the header still shows the ended role"
    )  # /me asked again

    # 8. A grant that runs out by the DATABASE clock (inserted test-side: approved 14.5 minutes ago for 15 minutes).
    with database.superuser.begin() as conn:
        expiring = conn.execute(
            text(
                "INSERT INTO accesshub.privileged_access_requests (company_id, employee_id, role, duration_minutes,"
                " reason, status, requested_at, decided_by_employee_id, decided_at, expires_at)"
                " VALUES (:c, :e, 'hr_manager', 15, 'E2E grant that runs out', 'approved',"
                " now() - interval '16 minutes', :by, now() - interval '870 seconds',"
                " now() - interval '870 seconds' + interval '15 minutes') RETURNING id"
            ),
            {"c": company_id, "e": bob_id, "by": company.admin_employee_id},
        ).scalar_one()
    bob.page.get_by_role("link", name="Your account").click(timeout=UI_TIMEOUT_MS)
    bob.expect_heading("Your account")
    open_temporary_access(bob)  # also asks /me again
    my_running_role(bob).wait_for(timeout=UI_TIMEOUT_MS)
    badge(bob).wait_for(timeout=UI_TIMEOUT_MS)
    console_link(bob).click(timeout=UI_TIMEOUT_MS)
    bob.expect_heading("Admin console")
    bob.page.get_by_role("list", name="Employees").wait_for(timeout=UI_TIMEOUT_MS)

    # The header asks /me again when the database's time is up: the badge and the console link go away by themselves.
    assert wait_for(lambda: badge(bob).count() == 0, timeout=60), "the header still shows the expired role"
    assert console_link(bob).count() == 0
    # Phase 7 (Stage 7.6): the console that is still open asked /me again too, so it no longer OFFERS what the grant
    # allowed - there is no "Add an employee" button left to try. (That the backend refuses an expired grant is proven
    # in tests/integration/test_api_privileged_access.py; step 7 above shows a refusal in the browser.)
    bob.page.get_by_text("Access denied", exact=True).wait_for(timeout=UI_TIMEOUT_MS)
    assert bob.page.get_by_role("button", name="Add an employee", exact=True).count() == 0
    stored = one(database, "SELECT status, expires_at < now() AS over FROM accesshub.privileged_access_requests"
                           " WHERE id = :i", i=expiring)  # fmt: skip
    assert stored == {
        "status": "approved",
        "over": True,
    }  # nothing wrote "expired" - and the grant gave nothing

    # Keycloak was never involved, and neither browser stored, leaked or sent a token anywhere but the API.
    assert client_roles(realm, bob_sub) == keycloak_before == {}
    assert_clean_browser(admin)
    assert_clean_browser(bob)
