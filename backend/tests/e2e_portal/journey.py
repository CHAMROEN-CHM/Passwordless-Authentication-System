"""Phase 3.8b: the employee journey through the REAL portal, as reusable steps.

HR's part (create the employee, send the invitation) goes through the API exactly as in Phase 3.8a - the portal has no
HR screens yet. Everything the EMPLOYEE does happens in the browser: the invitation page, "Continue", Keycloak's passkey
set-up page (virtual authenticator), and the portal's sign-in.
"""

from __future__ import annotations

from types import SimpleNamespace

from tests.e2e.support import PORTAL
from tests.e2e.test_passkey_onboarding import create_employee, invite, keycloak_links
from tests.e2e_portal.support import UI_TIMEOUT_MS, PortalPerson

ACCOUNT_HEADING = "Your account"
INVITED_HEADING = "You're invited to AccessHub"


def invitation_for(api, acme, mailpit, database, label: str) -> tuple[SimpleNamespace, str]:
    """HR creates an employee and invites them; returns the employee and the token from the e-mailed link."""
    employee = create_employee(api, acme, mailpit, database, label)
    return employee, invite(api, acme, mailpit, employee, mails_before=0)


def open_invitation(person: PortalPerson, token: str) -> None:
    """Opens the e-mailed link as a click in a mail program does: a new page load."""
    person.fresh_load(f"{PORTAL}/invite#{token}")
    person.expect_heading(INVITED_HEADING)


def accept_invitation(person: PortalPerson, token: str) -> None:
    open_invitation(person, token)
    person.click("Continue")
    person.expect_heading("Check your e-mail")


def register_from_setup_mail(person: PortalPerson, mailpit, employee: SimpleNamespace) -> None:
    """Keycloak's e-mailed set-up link (the second mail after the invitation), on Keycloak's own pages."""
    (link,) = keycloak_links(mailpit, employee.email, 2)
    assert person.register_passkey(link) == "registered"


def sign_in_from_start_page(person: PortalPerson) -> None:
    person.open("/")
    person.sign_in_with_portal_button("Sign in with your passkey")


def wait_for_passkeys(person: PortalPerson) -> None:
    """Step 3.7: the account page loads the passkeys card (POST /me/passkeys/sync) right after the account itself.
    Waiting for its list makes the order of API calls a test then checks deterministic."""
    person.page.get_by_role("list", name="Your passkeys").wait_for(timeout=UI_TIMEOUT_MS)


def onboard_through_portal(person: PortalPerson, api, acme, mailpit, database, label: str) -> SimpleNamespace:
    """Invitation -> Continue -> passkey -> first sign-in (the portal activates) -> the account page."""
    employee, token = invitation_for(api, acme, mailpit, database, label)
    accept_invitation(person, token)
    register_from_setup_mail(person, mailpit, employee)
    sign_in_from_start_page(person)
    person.expect_heading(ACCOUNT_HEADING)
    person.page.get_by_text(employee.email, exact=True).wait_for()
    wait_for_passkeys(person)
    return employee
