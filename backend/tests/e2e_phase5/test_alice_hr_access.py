"""Phase 5, end to end: Alice is onboarded, given HR access in the portal's admin console, uses the HR application
through single sign-on, and loses the access again - with every session ending (decisions D1-D6).

Everything a person does happens in a real browser with a virtual passkey: the company administrator works only in
the portal's admin console; Alice uses her invitation link, Keycloak's passkey pages, the portal, and the HR and Finance
applications. The test checks what each person sees AND what really happened: the database row and audit events, the
Keycloak role mapping, the access token HR received, the Keycloak sessions, and the HR application's own session store.
Nothing secret is printed: failure messages name places and states, never a token or a secret.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import text

from tests.e2e.support import decode_claims
from tests.e2e.test_demo_apps_live import app_cookie, signed_in_session, wait_until
from tests.e2e_phase5.journey import (
    FINANCE,
    HR,
    add_employee,
    give_hr_access,
    hr_section,
    invitation_token,
    remove_hr_access,
    select_employee,
    send_invitation,
    sign_in_to_console,
    visit,
)
from tests.e2e_portal.journey import accept_invitation, register_from_setup_mail, sign_in_from_start_page
from tests.e2e_portal.support import UI_TIMEOUT_MS, assert_clean_browser, wait_for

pytestmark = pytest.mark.portal_e2e


# ------------------------------------------------------------------------------------------------ helpers


def employee_by_email(database, email: str) -> dict[str, Any]:
    with database.superuser.connect() as conn:
        return dict(
            conn.execute(
                text("SELECT id, keycloak_user_id, status FROM accesshub.employees WHERE email = :e"),
                {"e": email},
            )
            .mappings()
            .one()
        )


def keycloak_user_of(database, employee_id: uuid.UUID) -> str:
    with database.superuser.connect() as conn:
        return str(
            conn.execute(
                text("SELECT keycloak_user_id FROM accesshub.employees WHERE id = :e"), {"e": employee_id}
            ).scalar_one()
        )


def roles_in_db(database, employee_id: uuid.UUID) -> set[str]:
    with database.superuser.connect() as conn:
        rows = conn.execute(
            text("SELECT role FROM accesshub.employee_roles WHERE employee_id = :e"), {"e": employee_id}
        ).scalars()
        return set(rows)


def audit(database, employee_id: uuid.UUID, action: str) -> list[dict[str, Any]]:
    with database.superuser.connect() as conn:
        return [
            dict(row)
            for row in conn.execute(
                text(
                    "SELECT outcome, reason, details, actor_sub FROM accesshub.audit_events"
                    " WHERE target_id = :e AND action = :a ORDER BY occurred_at"
                ),
                {"e": employee_id, "a": action},
            ).mappings()
        ]


def client_roles(realm, keycloak_user_id: uuid.UUID) -> dict[str, list[str]]:
    """Alice's client roles straight from Keycloak (the test's own admin view, not the service account's)."""
    mappings = realm.api.get(f"/users/{keycloak_user_id}/role-mappings").get("clientMappings") or {}
    return {client: sorted(role["name"] for role in entry["mappings"]) for client, entry in mappings.items()}


def keycloak_sessions(realm, keycloak_user_id: uuid.UUID) -> list[Any]:
    return realm.api.get(f"/users/{keycloak_user_id}/sessions")


# --------------------------------------------------------------------------------------------- the journey


def test_alice_is_onboarded_given_hr_access_in_the_console_uses_it_through_sso_and_loses_it_again(
    realm, api, apps, company, people, mailpit, database
) -> None:
    admin = company.admin
    hr_client, finance_client = str(realm.clients["hr-app"]), str(realm.clients["finance-app"])

    # 1. The company administrator signs in to the admin console with a passkey.
    sign_in_to_console(admin)
    assert admin.page.get_by_role("link", name="Admin console").count() == 1  # the navigation offers it

    # 2. ... adds Alice (she starts as invited, with no access) ...
    alice_email = f"e2e-alice-{uuid.uuid4().hex[:12]}@test.accesshub.invalid"
    mailpit.watch(alice_email)
    add_employee(admin, first_name="Alice", last_name="Example", email=alice_email, job_title="Analyst")
    alice_row = employee_by_email(database, alice_email)
    alice_id, alice_sub = alice_row["id"], alice_row["keycloak_user_id"]
    assert alice_row["status"] == "invited" and roles_in_db(database, alice_id) == set()
    # Before activation the HR button is refused in the page (R5) - and Keycloak has no role for her.
    assert hr_section(admin).get_by_role("button", name="Give HR access", exact=True).is_disabled()
    assert client_roles(realm, alice_sub) == {}

    # 3. ... and sends her the onboarding invitation.
    send_invitation(admin)
    token = invitation_token(mailpit, alice_email)

    # 4. Alice accepts it, creates her passkey on Keycloak's page and signs in: the portal activates her account.
    alice = people()
    accept_invitation(alice, token)
    register_from_setup_mail(alice, mailpit, SimpleNamespace(email=alice_email))
    sign_in_from_start_page(alice)
    alice.expect_heading("Your account")
    alice.page.get_by_text(alice_email, exact=True).wait_for(timeout=UI_TIMEOUT_MS)
    assert employee_by_email(database, alice_email)["status"] == "active"
    assert keycloak_sessions(realm, alice_sub) != []  # she holds a Keycloak (SSO) session from signing in

    # Before any grant, HR refuses her even though she is signed in to Keycloak.
    refused = visit(alice, f"{HR}/employees", until="No access")
    assert refused.prompted is False  # single sign-on: no second passkey ceremony

    # 5. The administrator refreshes the console, sees Alice active and gives her HR access.
    admin.click("Refresh")
    select_employee(admin, "Alice Example")
    hr_section(admin).get_by_text("No access", exact=True).wait_for(timeout=UI_TIMEOUT_MS)
    give_hr_access(admin)

    assert roles_in_db(database, alice_id) == {"hr_app_user"}
    (granted,) = audit(database, alice_id, "role.granted")
    assert granted["outcome"] == "success" and granted["details"] == {"role": "hr_app_user"}
    assert client_roles(realm, alice_sub) == {"hr-app": ["user"]}  # exactly hr-app:user - never Finance (D5)
    assert realm.api.get(f"/users/{alice_sub}/role-mappings/clients/{finance_client}") == []
    hr_roles = realm.api.get(f"/users/{alice_sub}/role-mappings/clients/{hr_client}")
    assert [role["name"] for role in hr_roles] == ["user"]

    # 6. Alice opens the HR application: single sign-on, and HR's token carries hr-app:user (and nothing of Finance).
    hr_page = visit(alice, f"{HR}/employees", until="Employee directory")
    assert hr_page.prompted is False
    hr_session = signed_in_session(apps.hr, app_cookie(alice, "hr_session"))
    assert hr_session is not None and hr_session.subject == str(alice_sub)
    claims = decode_claims(hr_session.access_token)
    assert claims.get("resource_access", {}).get("hr-app", {}).get("roles") == ["user"]
    assert "finance-app" not in claims.get("resource_access", {})
    hr_sid = hr_session.session_id
    assert apps.hr.rp.store.sessions_of(hr_sid) == 1

    # 7. Finance is a separate decision: HR access does not open it.
    visit(alice, f"{FINANCE}/invoices", until="No access")

    # 8. The administrator removes HR access (after a confirmation that explains every session of hers ends).
    explained = remove_hr_access(admin)
    assert "ends all of their sign-in sessions" in explained

    assert roles_in_db(database, alice_id) == set()
    (revoked,) = audit(database, alice_id, "role.revoked")
    assert revoked["outcome"] == "success"
    assert revoked["details"] == {"role": "hr_app_user", "signed_out_everywhere": True}
    assert client_roles(realm, alice_sub) == {}  # the Keycloak role is gone
    ended = wait_for(lambda: keycloak_sessions(realm, alice_sub) == [], timeout=10)
    assert ended, "Alice still has a Keycloak session"
    # Keycloak told the HR application by back-channel logout: its session for Alice is gone.
    assert wait_until(lambda: apps.hr.rp.store.sessions_of(hr_sid) == 0), "HR still holds Alice's session"

    # 9. Alice goes back to HR: she must use her passkey again, and HR now refuses her.
    again = visit(alice, f"{HR}/employees", until="No access")
    assert again.prompted is True  # her old session is dead: a new passkey ceremony was needed
    assert signed_in_session(apps.hr, app_cookie(alice, "hr_session")) is None

    # The administrator's own session was untouched, and their browser stayed clean (no token stored, leaked or sent
    # anywhere but the API; no request to a foreign origin; no CSP violation).
    assert "HR access removed" in admin.body_text()
    assert_clean_browser(admin)
    # Both changes are recorded as the administrator's own actions.
    admin_sub = keycloak_user_of(database, company.admin_employee_id)
    assert {str(granted["actor_sub"]), str(revoked["actor_sub"])} == {admin_sub}
