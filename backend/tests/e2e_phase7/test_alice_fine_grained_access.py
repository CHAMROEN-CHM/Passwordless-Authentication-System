"""Phase 7, end to end (fine-grained temporary permissions, ADR-0017): Alice, an ordinary employee, asks in the portal
for two SPECIFIC permissions - add employees (`employee:create`) and send onboarding invitations (`employee:invite`).
The server completes the set with the one companion it needs (`employee:read`, because sending an invitation needs the
employee's record). Dana, the company administrator, approves the whole set - only after a fresh passkey sign-in
(step-up). Alice gets the admin console link, lists employees, adds one and invites them: every audit event names the
request AND the exact permission that allowed it, with no role. Nothing else is offered, and the backend refuses what
the set does not contain. Dana ends the grant early; Alice's next attempt is refused and her open console closes.
Finally a grant runs out by the DATABASE clock while the console is open: it closes by itself.

Same method as tests/e2e_phase6/test_bob_temporary_access.py (real browsers with virtual passkeys; the request rows,
the audit events and Keycloak are checked as well as the screens). Done test-side, as there:
* the FIRST approval is answered with the backend's step-up challenge by a Playwright route; what follows is a real new
  passkey ceremony at Keycloak (max_age=0).
* the grant that runs out is inserted by the database superuser - approved 14.5 minutes ago for 15 minutes, the exact
  shape the API writes for a permission grant (no role, the complete sorted set).
* one request the portal never offers (suspend an employee) is sent with Alice's own browser session by rewriting the
  request line of one of her console's ordinary calls - the browser adds her token; the test never sees it.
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
    console_link,
    my_running_role,
    open_temporary_access,
    refresh_requests,
    running_now,
    try_to_add,
    waiting,
)
from tests.e2e_phase6.test_bob_temporary_access import answer_step_up_once, client_roles, events, one
from tests.e2e_phase7.journey import (
    ask_for_permissions,
    badge,
    end_permission_grant,
    requested_permissions,
    send_once_instead,
)
from tests.e2e_portal.journey import accept_invitation, register_from_setup_mail, sign_in_from_start_page
from tests.e2e_portal.support import API, UI_TIMEOUT_MS, assert_clean_browser, wait_for

pytestmark = pytest.mark.portal_e2e

REASON = "E2E onboarding backlog INC-7"
GRANTED = ["employee:create", "employee:invite", "employee:read"]  # as stored: complete and sorted


# ------------------------------------------------------------------------------------------------ helpers


def requests_of(database, employee_id: uuid.UUID) -> list[dict[str, Any]]:
    with database.superuser.connect() as conn:
        return [
            dict(row)
            for row in conn.execute(
                text(
                    "SELECT id, role, permissions, duration_minutes, reason, status, decided_by_employee_id,"
                    " decided_at, expires_at, closed_by_employee_id, close_reason"
                    " FROM accesshub.privileged_access_requests WHERE employee_id = :e ORDER BY requested_at"
                ),
                {"e": employee_id},
            ).mappings()
        ]


def done_by(database, company_id: uuid.UUID, action: str, actor_id: uuid.UUID) -> list[dict[str, Any]]:
    return [e for e in events(database, company_id, action) if e["actor_id"] == actor_id]


def tag(request_id: uuid.UUID, permission: str) -> dict[str, Any]:
    """ADR-0017 Decision G: a permission grant has no role; `permission` is the exact one the route checked."""
    return {"access_request_id": str(request_id), "role": None, "permission": permission}


def employees_named(database, email: str) -> int:
    with database.superuser.connect() as conn:
        return conn.execute(
            text("SELECT count(*) FROM accesshub.employees WHERE email = :e"), {"e": email}
        ).scalar_one()


# --------------------------------------------------------------------------------------------- the journey


def test_alice_gets_specific_temporary_permissions_uses_them_and_loses_them(
    realm, api, company, people, mailpit, database
):
    admin, company_id = company.admin, company.company_id

    # 1-3. Dana (permanent company administrator) signs in, adds Alice and invites her; Alice registers her OWN passkey.
    sign_in_to_console(admin)
    alice_email = f"e2e-alice-{uuid.uuid4().hex[:12]}@test.accesshub.invalid"
    mailpit.watch(alice_email)
    add_employee(admin, first_name="Alice", last_name="Example", email=alice_email)
    send_invitation(admin)
    alice = people()
    accept_invitation(alice, invitation_token(mailpit, alice_email))
    register_from_setup_mail(alice, mailpit, SimpleNamespace(email=alice_email))
    sign_in_from_start_page(alice)
    alice.expect_heading("Your account")
    alice.page.get_by_text(alice_email, exact=True).wait_for(timeout=UI_TIMEOUT_MS)
    alice_row = one(
        database,
        "SELECT id, keycloak_user_id, status FROM accesshub.employees WHERE email = :e",
        e=alice_email,
    )
    alice_id, alice_sub = alice_row["id"], alice_row["keycloak_user_id"]
    assert alice_row["status"] == "active"
    assert console_link(alice).count() == 0  # an ordinary employee: no console
    keycloak_before = client_roles(realm, alice_sub)

    # 4-5. Alice asks for employee:create + employee:invite. The form already shows the companion; the server adds it.
    open_temporary_access(alice)
    summary = ask_for_permissions(alice, ["employee:create", "employee:invite"], minutes=60, reason=REASON)
    assert summary.count("(you chose it)") == 2 and summary.count("(required)") == 1
    assert "View full employee records (required)" in summary  # employee:read, needed by employee:invite
    listed = requested_permissions(alice)
    assert all(name in listed for name in GRANTED)
    (asked,) = requests_of(database, alice_id)
    request_id = asked["id"]
    assert (asked["role"], asked["permissions"], asked["duration_minutes"], asked["reason"], asked["status"]) == (
        None, GRANTED, 60, REASON, "pending"
    )  # fmt: skip
    assert asked["decided_at"] is None and asked["expires_at"] is None
    (requested,) = events(database, company_id, "privileged_access.requested")
    assert requested["actor_id"] == alice_id and requested["target_id"] == request_id
    assert requested["details"]["requested_permissions"] == [
        "employee:create",
        "employee:invite",
    ]  # what she ticked
    assert requested["details"]["permissions"] == GRANTED and requested["details"]["role"] is None
    assert console_link(alice).count() == 0 and badge(alice, 3).count() == 0  # nothing until it is approved

    # 6. Dana sees the complete set and approves it as a whole - after a fresh passkey sign-in (step-up).
    refresh_requests(admin)
    waiting(admin).get_by_text("Alice Example").wait_for(timeout=UI_TIMEOUT_MS)
    shown = waiting(admin).inner_text()
    assert REASON in shown and "3 specific permissions" in shown
    assert "Exactly these permissions, approved together:" in shown
    approve_url = f"{API}/api/v1/privileged-access-requests/{request_id}/approve"
    answer_step_up_once(admin.page, approve_url)
    approve(admin, "Alice Example")
    admin.page.get_by_role("alert").get_by_text("Please confirm it's you").wait_for(timeout=UI_TIMEOUT_MS)
    admin.page.unroute(approve_url)
    assert requests_of(database, alice_id)[0]["status"] == "pending"  # the refused attempt changed nothing
    admin.sign_in_with_portal_button(
        "Confirm with your passkey"
    )  # a NEW passkey ceremony at the real Keycloak
    admin.expect_heading("Admin console")
    waiting(admin).get_by_text("Alice Example").wait_for(timeout=UI_TIMEOUT_MS)
    approve(admin, "Alice Example")
    notice(admin, "Temporary permissions approved")
    (granted,) = requests_of(database, alice_id)
    assert granted["status"] == "approved" and granted["decided_by_employee_id"] == company.admin_employee_id
    assert granted["permissions"] == GRANTED  # exactly the stored set - nothing added at approval
    assert granted["expires_at"] - granted["decided_at"] == timedelta(minutes=60)  # the database's clock
    (approved,) = events(database, company_id, "privileged_access.approved")
    assert approved["actor_id"] == company.admin_employee_id and approved["target_id"] == request_id

    # 7. Alice checks again: the grant runs - the header says so, and the console link appears.
    alice.click("Check again")
    my_running_role(alice).wait_for(timeout=UI_TIMEOUT_MS)
    assert "Approved by Dana Admin" in my_running_role(alice).inner_text()
    badge(alice, 3).wait_for(timeout=UI_TIMEOUT_MS)
    console_link(alice).click(timeout=UI_TIMEOUT_MS)
    alice.expect_heading("Admin console")

    # 8. She lists employees (the companion employee:read), adds one (employee:create) and invites them (employee:invite).
    staff = alice.page.get_by_role("list", name="Employees")
    staff.get_by_text("Dana Admin").wait_for(timeout=UI_TIMEOUT_MS)
    carol_email = f"e2e-carol-{uuid.uuid4().hex[:12]}@test.accesshub.invalid"
    mailpit.watch(carol_email)
    add_employee(alice, first_name="Carol", last_name="Example", email=carol_email)
    alice.page.get_by_role("region", name="Onboarding invitation").wait_for(timeout=UI_TIMEOUT_MS)
    send_invitation(alice)
    invitation_token(mailpit, carol_email)  # the invitation really went out (its link is never printed)
    carol = one(database, "SELECT id, status FROM accesshub.employees WHERE email = :e", e=carol_email)
    assert carol["status"] == "invited"

    listings = done_by(
        database, company_id, "employee.listed", alice_id
    )  # reads under a grant are recorded too
    assert listings and all(e["details"]["elevation"] == tag(request_id, "employee:read") for e in listings)
    (created,) = [
        e
        for e in done_by(database, company_id, "employee.created", alice_id)
        if e["target_id"] == carol["id"]
    ]
    assert created["details"]["elevation"] == tag(request_id, "employee:create")
    (invited,) = done_by(database, company_id, "invitation.created", alice_id)
    (sent,) = done_by(database, company_id, "invitation.sent", alice_id)
    assert invited["details"]["employee_id"] == str(carol["id"])
    assert (
        invited["details"]["elevation"] == sent["details"]["elevation"] == tag(request_id, "employee:invite")
    )

    # 9. Nothing outside the set: the console offers no HR access, no decisions and no activity log ...
    assert (
        alice.page.get_by_role("region", name="HR application access").count() == 0
    )  # role:read / role:assign
    assert alice.page.get_by_role("heading", name="Temporary access").count() == 0  # privileged:approve
    assert alice.page.get_by_role("list", name="Privileged activity").count() == 0  # audit:read_privileged
    # ... and the backend refuses what the portal never offers: suspending Carol, sent with Alice's own session.
    list_url = f"{API}/api/v1/employees"
    send_once_instead(alice, list_url, method="POST", url=f"{API}/api/v1/employees/{carol['id']}/suspend")
    alice.click("Refresh")
    assert wait_for(
        lambda: [
            e
            for e in done_by(database, company_id, "authz.denied", alice_id)
            if e["reason"] == "missing_permission:employee:suspend"
        ]
    ), "no refusal was recorded for the suspension"
    alice.page.unroute(list_url)
    (suspend_refused,) = [
        e
        for e in done_by(database, company_id, "authz.denied", alice_id)
        if e["reason"] == "missing_permission:employee:suspend"
    ]
    assert suspend_refused["details"]["method"] == "POST"
    assert suspend_refused["details"]["route"] == "/api/v1/employees/{employee_id}/suspend"
    assert "elevation" not in suspend_refused["details"]  # no grant allowed it
    assert one(database, "SELECT status FROM accesshub.employees WHERE id = :i", i=carol["id"]) == {
        "status": "invited"
    }
    assert events(database, company_id, "employee.suspended") == []
    alice.page.get_by_role("button", name="Refresh", exact=True).wait_for(timeout=UI_TIMEOUT_MS)
    alice.click("Refresh")  # the console's own list again
    staff.get_by_text("Carol Example").wait_for(timeout=UI_TIMEOUT_MS)

    # Dana sees the running grant and, in the activity list, what Alice did with WHICH permission.
    refresh_requests(admin)
    running_now(admin).get_by_text("Alice Example").wait_for(timeout=UI_TIMEOUT_MS)
    entries = activity(admin).get_by_role("listitem")
    seen = [entries.nth(i).inner_text() for i in range(entries.count())]
    (added,) = [
        entry for entry in seen if entry.startswith("employee.created") and "By Alice Example" in entry
    ]
    assert "With temporary permissions" in added and "(employee:create)" in added
    assert f"Request {str(request_id)[:8].upper()}" in added
    (mailed,) = [
        entry for entry in seen if entry.startswith("invitation.sent") and "By Alice Example" in entry
    ]
    assert "With temporary permissions" in mailed and "(employee:invite)" in mailed

    # 10-11. Dana ends the grant early. Alice's next attempt is refused - attributed to nothing - and her open console
    # closes after that refusal (it asks /me again): no console, no link, no badge.
    end_permission_grant(admin, "Alice Example")
    (ended,) = requests_of(database, alice_id)
    assert (ended["status"], ended["close_reason"], ended["closed_by_employee_id"]) == (
        "revoked", "administrator", company.admin_employee_id
    )  # fmt: skip
    dave_email = f"e2e-dave-{uuid.uuid4().hex[:12]}@test.accesshub.invalid"
    try_to_add(alice, "Dave", dave_email)
    alice.page.get_by_text("Access denied", exact=True).wait_for(timeout=UI_TIMEOUT_MS)
    assert alice.page.get_by_role("button", name="Add an employee", exact=True).count() == 0
    assert employees_named(database, dave_email) == 0
    denied = done_by(database, company_id, "authz.denied", alice_id)
    (add_refused,) = [e for e in denied if e["reason"] == "missing_permission:employee:create"]
    assert add_refused["details"]["method"] == "POST"
    assert all("elevation" not in e["details"] for e in denied)
    assert wait_for(lambda: badge(alice, 3).count() == 0), "the header still shows the ended grant"
    assert console_link(alice).count() == 0

    # A grant that runs out by the DATABASE clock (inserted test-side: approved 14.5 minutes ago for 15 minutes).
    with database.superuser.begin() as conn:
        expiring = conn.execute(
            text(
                "INSERT INTO accesshub.privileged_access_requests (company_id, employee_id, role, permissions,"
                " duration_minutes, reason, status, requested_at, decided_by_employee_id, decided_at, expires_at)"
                " VALUES (:c, :e, NULL, CAST(:p AS text[]), 15, 'E2E grant that runs out', 'approved',"
                " now() - interval '16 minutes', :by, now() - interval '870 seconds',"
                " now() - interval '870 seconds' + interval '15 minutes') RETURNING id"
            ),
            {"c": company_id, "e": alice_id, "p": GRANTED, "by": company.admin_employee_id},
        ).scalar_one()
    alice.page.get_by_role("link", name="Your account").click(timeout=UI_TIMEOUT_MS)
    alice.expect_heading("Your account")
    open_temporary_access(alice)  # also asks /me again
    my_running_role(alice).wait_for(timeout=UI_TIMEOUT_MS)
    badge(alice, 3).wait_for(timeout=UI_TIMEOUT_MS)
    console_link(alice).click(timeout=UI_TIMEOUT_MS)
    alice.expect_heading("Admin console")
    staff.wait_for(timeout=UI_TIMEOUT_MS)
    assert alice.page.get_by_role("button", name="Add an employee", exact=True).count() == 1

    # The header asks /me again when the database's time is up; the open console follows (Stage 7.6).
    assert wait_for(lambda: badge(alice, 3).count() == 0, timeout=60), (
        "the header still shows the expired grant"
    )
    assert console_link(alice).count() == 0
    alice.page.get_by_text("Access denied", exact=True).wait_for(timeout=UI_TIMEOUT_MS)
    assert alice.page.get_by_role("button", name="Add an employee", exact=True).count() == 0
    stored = one(database, "SELECT status, expires_at < now() AS over FROM accesshub.privileged_access_requests"
                           " WHERE id = :i", i=expiring)  # fmt: skip
    assert stored == {
        "status": "approved",
        "over": True,
    }  # nothing wrote "expired" - and the grant gives nothing

    # Keycloak was never involved, and neither browser stored, leaked or sent a token anywhere but the API.
    assert client_roles(realm, alice_sub) == keycloak_before == {}
    assert_clean_browser(admin)
    assert_clean_browser(alice)
