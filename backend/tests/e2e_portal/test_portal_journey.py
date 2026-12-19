"""Phase 3.8b: the REAL AccessHub portal (a production build, real CSP) in a real browser, end to end.

Every step an employee takes happens in Chromium: the invitation page, "Continue", Keycloak's own passkey pages
(Playwright's virtual authenticator: a real key pair and real signatures), the portal's sign-in, callback, account page
and sign-out. Keycloak is a temporary realm configured by the real setup script; the API is the real API process.

Nothing in the portal is changed for these tests. Faults are injected only from the TEST side: Playwright network
routes (a failed or tampered response), the browser's clock, the browser's own storage (as an attacker with
access to it would), and the test database / the temporary realm's admin API.

Secrets never reach the output: checks compare tokens test-side and report only WHERE something leaked.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import text

from tests.e2e.conftest import send_setup_email
from tests.e2e.support import CALLBACK, KEYCLOAK, PORTAL, private_key_variants
from tests.e2e.test_passkey_onboarding import create_employee, employee_row, invitations_of
from tests.e2e_portal.journey import (
    ACCOUNT_HEADING,
    accept_invitation,
    invitation_for,
    onboard_through_portal,
    open_invitation,
    register_from_setup_mail,
    sign_in_from_start_page,
    wait_for_passkeys,
)
from tests.e2e_portal.support import (
    ACTIVATION,
    API,
    ME,
    REDEEM,
    SYNC,
    UI_TIMEOUT_MS,
    assert_clean_browser,
    is_jwks_request,
    is_me_request,
    is_token_request,
)
from tests.support.keycloak_mail import setup_link

pytestmark = pytest.mark.portal_e2e


# ------------------------------------------------------------------ A + B: invitation, passkey, first sign-in


def test_an_invited_employee_onboards_and_is_activated_through_the_real_portal(
    people, api, acme, mailpit, database, portal
) -> None:
    person = people()
    employee, token = invitation_for(api, acme, mailpit, database, "journey")
    invitation_token = {"invitation token": token}

    # A1-A4: the page opens, takes the token out of the address bar, and sends NOTHING.
    open_invitation(person, token)
    assert person.page.url == f"{PORTAL}/invite"
    assert person.api_calls() == []
    assert person.leaks(invitation_token) == []
    assert person.portal_console_problems() == []

    # A5-A6: one click, one redemption - the token travels only in the body of that POST.
    person.click("Continue")
    person.expect_heading("Check your e-mail")
    assert person.api_calls() == [(*REDEEM, 200)]
    (redeem_body,) = [s.body for s in person.sent if (s.method, s.url) == ("POST", f"{API}{REDEEM[1]}")]
    carried = json.loads(redeem_body)
    exactly_the_token = list(carried) == ["token"] and carried["token"] == token  # compared, never printed
    assert exactly_the_token, "the redeem request must carry exactly {token: <the link's token>}"
    assert [
        s.url for s in person.sent if s.body and token.encode() in s.body and not s.url.endswith(REDEEM[1])
    ] == []
    assert invitations_of(database, employee.id)[0]["status"] == "redeemed"

    # A7: Keycloak's own passkey ceremony, from the e-mailed set-up link.
    register_from_setup_mail(person, mailpit, employee)
    assert employee_row(database, employee.id)["status"] == "invited"  # a passkey alone activates nothing

    # The account page must show what the API says, not what a token says: change the database record so it
    # differs from the Keycloak account (whose last name is still "Journey").
    with database.superuser.begin() as conn:
        conn.execute(
            text(
                "UPDATE accesshub.employees SET last_name = 'Fromdatabase', job_title = 'Database Title' WHERE id = :e"
            ),
            {"e": employee.id},
        )

    # B1-B5: sign in from the portal - code exchange, ID-token check, THEN the API: /me 403 -> activation -> /me.
    sign_in_from_start_page(person)
    person.expect_heading(ACCOUNT_HEADING)
    person.page.get_by_text(employee.email, exact=True).wait_for()
    wait_for_passkeys(person)
    assert person.token_grants() == ["authorization_code"]
    assert [c for c in person.api_calls() if c[:2] != REDEEM[:2]] == [
        (*ME, 403),
        (*ACTIVATION, 200),
        (*ME, 200),
        (*SYNC, 200),  # step 3.7: the passkeys card - only once the account is shown
    ]
    token_at = person.index_of(is_token_request)
    keys_at = person.index_of(is_jwks_request)
    me_at = person.index_of(is_me_request)
    assert (
        0 <= token_at < keys_at < me_at
    )  # Keycloak's keys are fetched (ID token verified) before any API call
    (activation,) = [s for s in person.sent if (s.method, s.url) == ("POST", f"{API}{ACTIVATION[1]}")]
    assert activation.body == b""  # no body: the backend decides from the token, its database and Keycloak
    access_tokens = [v for k, v in person.secrets().items() if k.startswith("access_token")]
    assert len(access_tokens) == 1
    bearer_ok = [s.headers.get("authorization") == f"Bearer {access_tokens[0]}" for s in person.sent
                 if s.url.startswith(f"{API}/api/v1/") and s.method in ("GET", "POST") and not s.url.endswith(REDEEM[1])]  # fmt: skip
    assert bearer_ok == [True, True, True, True]  # /me, activation, /me, passkeys sync
    assert employee_row(database, employee.id)["status"] == "active"
    assert invitations_of(database, employee.id)[0]["status"] == "completed"

    # B6-B7: /me data - the database's names and the company, never the token's.
    page = person.page.inner_text("main")
    assert "E2E Fromdatabase" in page and "Database Title" in page and "E2E Acme" in page and "Active" in page
    assert "Journey" not in page

    # F: nothing persisted, leaked, or sent anywhere unexpected; no private key material anywhere near the portal.
    assert_clean_browser(person)
    (credential,) = person.credentials()
    private_key = {
        f"private key form {i}": v
        for i, v in enumerate(sorted(private_key_variants(credential["privateKey"])))
    }
    assert person.leaks(private_key) == []

    # A9: the link works once - in another browser, it is refused, with the advice to just sign in.
    other = people()
    open_invitation(other, token)
    other.click("Continue")
    alert = other.page.get_by_role("alert")
    alert.wait_for()
    assert "This invitation link is no longer valid" in alert.inner_text()
    assert (
        "If you already have a passkey for AccessHub, you don't need this link any more: just sign in."
        in alert.inner_text()
    )
    assert other.button("Sign in").is_visible() and other.button("Continue").count() == 0
    assert other.api_calls() == [(*REDEEM, 410)]


# ------------------------------------------------------------------ K21: Keycloak's "Back to application" link


def test_keycloaks_back_to_application_link_after_set_up_lands_on_a_calm_page_and_sign_in_works(
    people, api, acme, mailpit, database
) -> None:
    """K21, measured (step 3.9): Keycloak's "Your account has been updated" page, after the e-mailed passkey set-up,
    links back to the registered redirect URI - the portal's callback with NOTHING in the address. The portal shows
    a calm fixed message (not "could not be completed safely"), starts nothing, and its "Sign in" then finishes the
    onboarding normally."""
    person = people()
    employee, token = invitation_for(api, acme, mailpit, database, "backlink")
    accept_invitation(person, token)
    register_from_setup_mail(person, mailpit, employee)  # ends on Keycloak's "Your account has been updated"

    back = person.page.get_by_role("link", name=re.compile(r"back to application", re.IGNORECASE))
    href = urlsplit(back.get_attribute("href", timeout=UI_TIMEOUT_MS) or "")
    # Compared by parts; a failure shows the address without its query and the parameter NAMES only.
    target = f"{href.scheme}://{href.netloc}{href.path}"
    assert target == CALLBACK, target
    assert sorted(parse_qs(href.query)) == [], sorted(parse_qs(href.query))

    back.click()
    person.page.wait_for_url(CALLBACK, timeout=UI_TIMEOUT_MS)
    person.expect_heading("Sign in to continue")
    message = person.page.get_by_role("status").inner_text()
    assert "There is no sign-in to finish here" in message
    assert "If you have just set up your passkey, you can now sign in with it." in message
    assert person.page.get_by_role("alert").count() == 0  # not the "could not be completed safely" error
    assert person.token_grants() == []  # nothing was exchanged ...
    assert person.api_calls() == [(*REDEEM, 200)]  # ... and the API was not asked anything
    assert person.browser_state()["sessionStorage"] == []
    assert_clean_browser(person)

    person.sign_in_with_portal_button("Sign in")
    person.expect_heading(ACCOUNT_HEADING)
    person.page.get_by_text(employee.email, exact=True).wait_for()
    wait_for_passkeys(person)
    assert [c for c in person.api_calls() if c[:2] != REDEEM] == [
        (*ME, 403),
        (*ACTIVATION, 200),
        (*ME, 200),
        (*SYNC, 200),
    ]
    assert employee_row(database, employee.id)["status"] == "active"
    assert_clean_browser(person)


# ------------------------------------------------------------------ C: a returning employee


def test_a_returning_employee_signs_in_without_any_activation(signed_in_employee, wallet) -> None:
    person = signed_in_employee
    person.page.get_by_text(wallet.employee.email, exact=True).wait_for()
    # straight to /me: no activation for an active employee (then the passkeys card)
    assert person.api_calls() == [(*ME, 200), (*SYNC, 200)]
    assert person.token_grants() == ["authorization_code"]
    page = person.page.inner_text("main")
    assert "E2E Acme" in page and "Active" in page and "E2E Wallet" in page
    # the authorize request: the portal's settings, PKCE S256, and no forced re-authentication for a normal sign-in
    (authorize,) = [
        s for s in person.sent if s.url.startswith(f"{KEYCLOAK}/realms/") and "/openid-connect/auth?" in s.url
    ]
    query = parse_qs(urlsplit(authorize.url).query)
    assert query["code_challenge_method"] == ["S256"] and query["response_type"] == ["code"]
    assert query["scope"] == ["openid profile email organization"] and query["redirect_uri"] == [
        f"{PORTAL}/auth/callback"
    ]
    assert "max_age" not in query and "prompt" not in query
    assert_clean_browser(person)


# ------------------------------------------------------------------ invitation links the portal must refuse


def test_unknown_expired_and_broken_invitation_links_are_refused(
    people, api, acme, mailpit, database
) -> None:
    person = people()
    gone = "This invitation link is no longer valid"

    # An unknown token of the right shape: the backend refuses it (410), the portal shows its own words.
    open_invitation(person, secrets.token_urlsafe(32))
    person.click("Continue")
    person.page.get_by_role("alert").get_by_text(gone).wait_for()

    # An invitation whose time ran out (made in the test database, as in Phase 3.8a).
    employee = create_employee(api, acme, mailpit, database, "expired-link")
    token = secrets.token_urlsafe(32)
    with database.superuser.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO accesshub.invitations (company_id, employee_id, token_hash, sent_to_email, purpose,"
                " created_by_sub, created_at, expires_at, status) VALUES (:c, :e, :h, :m, 'onboarding', :by,"
                " now() - interval '40 minutes', now() - interval '10 minutes', 'pending')"
            ),
            {"c": acme.company_id, "e": employee.id, "h": hashlib.sha256(token.encode()).digest(),
             "m": employee.email, "by": uuid.uuid4()},
        )  # fmt: skip
    open_invitation(person, token)
    person.click("Continue")
    person.page.get_by_role("alert").get_by_text(gone).wait_for()
    assert [i["status"] for i in invitations_of(database, employee.id)] == ["expired"]

    # A damaged link, no link at all, and a token in the query string: nothing is sent.
    person.fresh_load(f"{PORTAL}/invite#{token[:20]}")
    person.expect_heading("This invitation link is incomplete")
    person.fresh_load(f"{PORTAL}/invite")
    person.expect_heading("Open the link from your invitation e-mail")
    person.fresh_load(f"{PORTAL}/invite?token={token}")
    person.expect_heading("Open the link from your invitation e-mail")
    assert person.page.url == f"{PORTAL}/invite"  # the query string was removed from the address
    assert person.page.get_by_role("button").count() == 0

    assert person.api_calls() == [(*REDEEM, 410), (*REDEEM, 410)]
    assert_clean_browser(person)


# ------------------------------------------------------------------ the backend decides; the portal shows it


def test_the_backend_refuses_an_activation_and_the_portal_explains_it(
    people, api, acme, mailpit, database, realm
) -> None:
    person = people()
    employee, token = invitation_for(api, acme, mailpit, database, "review")
    accept_invitation(person, token)
    register_from_setup_mail(person, mailpit, employee)
    # The Keycloak account no longer matches the invitation (its e-mail was changed behind AccessHub's back): the
    # backend's live check during activation must catch it - the portal has no say in it.
    realm.api.request(
        "PUT",
        f"/users/{employee.keycloak_user_id}",
        json={"email": f"changed-{secrets.token_hex(6)}@test.accesshub.invalid"},
    )

    sign_in_from_start_page(person)

    person.expect_heading("Your account is not ready yet")
    assert "Your account needs to be checked" in person.page.get_by_role("alert").inner_text()
    assert "account_needs_review" not in person.page.inner_text(
        "body"
    )  # the code picks a message; never shown
    assert [c for c in person.api_calls() if c[:2] != REDEEM] == [
        (*ME, 403),
        (*ACTIVATION, 409),
    ]  # once, no retry
    assert employee_row(database, employee.id)["status"] == "invited"
    assert [i["status"] for i in invitations_of(database, employee.id)] == ["revoked"]
    assert person.button("Sign out").is_visible()
    assert_clean_browser(person)


def test_a_suspended_employee_cannot_use_the_portal(people, api, acme, mailpit, database) -> None:
    person = people()
    employee = onboard_through_portal(person, api, acme, mailpit, database, "suspended")
    with database.superuser.begin() as conn:
        conn.execute(
            text("UPDATE accesshub.employees SET status = 'suspended' WHERE id = :e"), {"e": employee.id}
        )
    before = len(person.api_calls())

    person.page.reload()  # a new page: the next sign-in asks the backend again
    sign_in_from_start_page(person)

    person.expect_heading("Access denied")
    # /me refuses; the backend is asked once whether an onboarding can be finished, and refuses too.
    assert person.api_calls()[before:] == [(*ME, 403), (*ACTIVATION, 403)]
    assert employee_row(database, employee.id)["status"] == "suspended"
    assert_clean_browser(person)


def test_a_platform_administrator_gets_the_agreed_message(people, realm, mailpit, database) -> None:
    person = people()
    email = f"e2e-admin-{secrets.token_hex(6)}@test.accesshub.invalid"
    mailpit.watch(email)
    realm.api.request(
        "POST",
        "/users",
        json={"username": email, "email": email, "firstName": "E2E", "lastName": "Admin",
              "enabled": True, "emailVerified": True},
    )  # fmt: skip
    (user,) = realm.api.get("/users", username=email, exact="true")
    send_setup_email(
        realm, uuid.UUID(user["id"])
    )  # no organization: a platform administrator belongs to none
    assert person.register_passkey(setup_link(mailpit.messages_to(email)[0]["Text"])) == "registered"
    with database.superuser.begin() as conn:
        conn.execute(
            text("INSERT INTO accesshub.platform_admins (keycloak_user_id) VALUES (:s)"), {"s": user["id"]}
        )

    sign_in_from_start_page(person)

    person.expect_heading("Platform administrator")
    assert (
        "Platform administrator access is not available yet."
        in person.page.get_by_role("status").inner_text()
    )
    assert person.api_calls() == [(*ME, 200)]  # never an activation for a platform administrator
    assert person.button("Sign out").is_visible()
    assert_clean_browser(person)
