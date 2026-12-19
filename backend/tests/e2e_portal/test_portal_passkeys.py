"""Step 3.7 in the REAL portal: the account page's "Your passkeys" card, in a real browser (Phase 3.8b infrastructure,
unchanged rules: test database only, one temporary realm, Mailpit only, the unmodified production build).

An employee manages ONLY their own passkeys, through the portal's buttons and Keycloak's own pages:
* "Add a passkey" - a full OIDC sign-in carrying kc_action=webauthn-register-passwordless; Keycloak runs its own
  registration ceremony on a SECOND device (a second virtual authenticator: Keycloak refuses to register the same
  authenticator twice), the portal comes back, and the backend records the new passkey and e-mails the owner.
* Removing one when the backend asks for a fresh sign-in (step-up, RFC 9470): the 401 + challenge is injected from
  the TEST side - a Playwright route answers that one DELETE, which never reaches the API - because a really stale
  sign-in needs a 5-minute wait. The backend's own step-up check is covered with forged tokens in
  tests/integration/test_api_passkeys.py. What follows is real: "Confirm with your passkey" signs in again at the
  real Keycloak with max_age=0 (a new passkey ceremony), and the removal then goes through.
* The real removal: Keycloak deletes that credential, AccessHub closes its record and e-mails the owner; the last
  passkey offers no Remove button (the backend's 409 for it is covered in the integration and 3.7 E2E tests).
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import text

from tests.e2e.support import KEYCLOAK, PORTAL
from tests.e2e.test_passkey_onboarding import audit_count, keycloak_credentials
from tests.e2e_portal.journey import ACCOUNT_HEADING, onboard_through_portal, wait_for_passkeys
from tests.e2e_portal.support import (
    API,
    ME,
    SYNC,
    UI_TIMEOUT_MS,
    PortalPerson,
    assert_clean_browser,
    wait_for,
)

pytestmark = pytest.mark.portal_e2e

STEP_UP_CHALLENGE = 'Bearer error="insufficient_user_authentication", error_description="A recent sign-in is required", max_age=300'
ADDED_SUBJECT = "A passkey was added to your AccessHub account"
REMOVED_SUBJECT = "A passkey was removed from your AccessHub account"


def labels_shown(person: PortalPerson) -> list[str]:
    items = person.page.get_by_role("list", name="Your passkeys").get_by_role("listitem")
    return [item.locator("p").first.inner_text() for item in items.all()]


def passkeys_in_keycloak(realm, employee) -> dict[str, str]:
    """{Keycloak credential id: label} of the person's passkeys - read from Keycloak, the owner of every passkey."""
    return {
        c["id"]: c.get("userLabel")
        for c in keycloak_credentials(realm, employee.keycloak_user_id)
        if c["type"] == "webauthn-passwordless"
    }


def known_passkeys(database, employee) -> dict[str, bool]:
    """{credential id: still active?} of AccessHub's own record (public metadata only)."""
    with database.superuser.connect() as conn:
        rows = conn.execute(
            text("SELECT credential_id, removed_at FROM accesshub.known_passkeys WHERE employee_id = :e"),
            {"e": employee.id},
        ).all()
    return {row.credential_id: row.removed_at is None for row in rows}


def subjects(mailpit, email: str) -> list[str]:
    return [m["Subject"] for m in mailpit.messages_to(email, expected=0)]


def authorize_queries(person: PortalPerson) -> list[dict[str, list[str]]]:
    return [
        parse_qs(urlsplit(s.url).query)
        for s in person.sent
        if s.url.startswith(f"{KEYCLOAK}/realms/") and "/openid-connect/auth?" in s.url
    ]


def test_an_employee_adds_and_removes_their_own_passkeys_in_the_portal(
    people, api, acme, mailpit, database, realm
) -> None:
    person = people()
    employee = onboard_through_portal(person, api, acme, mailpit, database, "passkeys")

    # One passkey: listed by its label (never an id), and no Remove button for it.
    assert labels_shown(person) == ["E2E passkey"]
    assert person.page.get_by_role("button", name="Remove E2E passkey").count() == 0
    person.page.get_by_text("This is your only passkey. Add another one before you can remove it.").wait_for()
    (first_id,) = passkeys_in_keycloak(realm, employee)
    assert first_id not in person.page.content()
    assert known_passkeys(database, employee) == {first_id: True}

    # ---- Add a passkey: Keycloak's own ceremony, on a second device.
    person.click("Add a passkey")
    person.page.wait_for_url(lambda url: url.startswith(KEYCLOAK), timeout=UI_TIMEOUT_MS)
    register = person.page.locator("#registerWebAuthn")
    sign_in_first = person.page.locator("#authenticateWebAuthnButton")
    register.or_(sign_in_first).first.wait_for(timeout=UI_TIMEOUT_MS)
    # Measured (step 3.9): Keycloak first asks for a passkey sign-in - the organization scope means it never answers
    # from its session alone - and only then shows its registration page. The existing device answers.
    assert sign_in_first.count() > 0, (
        "Keycloak must ask for a passkey sign-in before a new passkey is registered"
    )
    sign_in_first.click(timeout=UI_TIMEOUT_MS)
    register.wait_for(timeout=UI_TIMEOUT_MS)
    # The NEW passkey goes on a second device, as in real life. (Chromium's virtual authenticator holds at most one
    # discoverable passkey per user, so the browser now holds only the second device's passkey: from here on the
    # person uses the new device - to confirm the removal and to remove the old device's passkey.)
    person.replace_authenticator()
    register.click(timeout=UI_TIMEOUT_MS)  # navigator.credentials.create() on Keycloak's own page
    person.page.wait_for_url(lambda url: url.startswith(PORTAL), timeout=UI_TIMEOUT_MS)
    person.expect_heading(ACCOUNT_HEADING)
    person.page.get_by_text(employee.email, exact=True).wait_for()
    wait_for_passkeys(person)
    expect_labels = ["E2E passkey", "E2E passkey 2"]
    assert wait_for(lambda: sorted(labels_shown(person)) == expect_labels), labels_shown(person)

    adding = authorize_queries(person)[-1]
    assert adding["kc_action"] == ["webauthn-register-passwordless"]
    assert adding["code_challenge_method"] == ["S256"] and "max_age" not in adding  # Keycloak itself: K7
    in_keycloak = passkeys_in_keycloak(realm, employee)
    assert sorted(in_keycloak.values()) == expect_labels
    (second_id,) = set(in_keycloak) - {first_id}
    assert known_passkeys(database, employee) == {
        first_id: True,
        second_id: True,
    }  # recorded by the card's sync
    assert audit_count(database, "credential.added", employee.id) == 1
    assert wait_for(lambda: ADDED_SUBJECT in subjects(mailpit, employee.email))
    assert person.token_grants() == [
        "authorization_code",
        "authorization_code",
    ]  # a full, checked sign-in each

    # ---- Remove the first one; the backend asks for a fresh sign-in (injected once, test side).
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

    person.page.route(f"{API}/api/v1/me/passkeys/{first_id}", ask_for_a_fresh_sign_in, times=1)
    person.page.get_by_role("button", name="Remove E2E passkey", exact=True).click(timeout=UI_TIMEOUT_MS)
    person.page.get_by_role("group", name="Remove E2E passkey?").wait_for(timeout=UI_TIMEOUT_MS)
    person.click("Remove passkey")
    alert = person.page.get_by_role("alert")
    alert.get_by_text("Please confirm it's you").wait_for(timeout=UI_TIMEOUT_MS)
    person.page.unroute(f"{API}/api/v1/me/passkeys/{first_id}")
    assert person.page.get_by_role("heading", level=1).inner_text() == ACCOUNT_HEADING  # the session stays
    assert passkeys_in_keycloak(realm, employee).keys() == {first_id, second_id}  # nothing was deleted

    person.sign_in_with_portal_button(
        "Confirm with your passkey"
    )  # a NEW passkey ceremony at the real Keycloak
    person.expect_heading(ACCOUNT_HEADING)
    wait_for_passkeys(person)
    confirming = authorize_queries(person)[-1]
    assert confirming["max_age"] == ["0"] and "kc_action" not in confirming
    assert person.token_grants() == ["authorization_code"] * 3

    # ---- The real removal.
    person.page.get_by_role("button", name="Remove E2E passkey", exact=True).click(timeout=UI_TIMEOUT_MS)
    person.click("Remove passkey")
    person.page.get_by_role("status").get_by_text("Passkey removed").wait_for(timeout=UI_TIMEOUT_MS)
    assert wait_for(lambda: labels_shown(person) == ["E2E passkey 2"]), labels_shown(person)
    assert person.page.get_by_role("button", name="Remove E2E passkey 2").count() == 0  # the last one stays

    assert passkeys_in_keycloak(realm, employee) == {second_id: "E2E passkey 2"}  # Keycloak deleted it
    assert known_passkeys(database, employee) == {first_id: False, second_id: True}
    assert audit_count(database, "credential.removed", employee.id) == 1
    assert wait_for(lambda: REMOVED_SUBJECT in subjects(mailpit, employee.email))

    deletes = [s for s in person.sent if s.method == "DELETE" and s.url.startswith(f"{API}/api/v1/")]
    assert [urlsplit(s.url).path for s in deletes] == [f"/api/v1/me/passkeys/{first_id}"] * 2
    assert [s.body for s in deletes] == [
        b"",
        b"",
    ]  # only the credential id in the path; no person id anywhere
    current_access = person.issued("access_token")[-1]
    assert (
        deletes[-1].headers.get("authorization") == f"Bearer {current_access}"
    )  # the newest sign-in's token
    removal = f"/api/v1/me/passkeys/{first_id}"
    assert [c for c in person.api_calls() if c[0] == "DELETE"] == [
        ("DELETE", removal, 401),
        ("DELETE", removal, 204),
    ]
    # Back from "Confirm with your passkey": /me and the list; then the removal and the list again.
    calls_after_confirm = person.api_calls()[-4:]
    assert calls_after_confirm == [(*ME, 200), (*SYNC, 200), ("DELETE", f"/api/v1/me/passkeys/{first_id}", 204),
                                   (*SYNC, 200)]  # fmt: skip
    assert_clean_browser(person)
