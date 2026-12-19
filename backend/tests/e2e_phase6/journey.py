"""Phase 6: the portal steps of temporary access (basic PAM, ADR-0009) as reusable steps - the employee's card on the
account page and the company administrator's panel in the admin console.

Every step waits for what the person would see; nothing reads a token. Failure messages name places, never values.
"""

from __future__ import annotations

from typing import Any

from tests.e2e_phase5.journey import notice
from tests.e2e_portal.support import UI_TIMEOUT_MS, PortalPerson

# ------------------------------------------------------------------------------------------ the employee


def open_temporary_access(person: PortalPerson) -> None:
    """On the account page: open the card (it loads the person's requests only now)."""
    person.click("Manage temporary access")


def ask_for_access(person: PortalPerson, *, role: str, minutes: int, reason: str) -> None:
    form = person.page.get_by_role("form", name="Ask for temporary access")
    form.wait_for(timeout=UI_TIMEOUT_MS)
    # exact: since Phase 7 the form also has the radio "A whole role" (its label contains "role" too).
    form.get_by_label("Role", exact=True).select_option(role)
    form.get_by_label("For how long").select_option(str(minutes))
    form.get_by_label("Reason").fill(reason)
    form.get_by_role("button", name="Ask for access", exact=True).click()
    notice(person, "Request sent")
    person.page.get_by_role("region", name="Your open request").wait_for(timeout=UI_TIMEOUT_MS)


def my_open_request(person: PortalPerson) -> Any:
    return person.page.get_by_role("region", name="Your open request")


def my_running_role(person: PortalPerson) -> Any:
    return person.page.get_by_role("region", name="Your temporary role")


def badge(person: PortalPerson) -> Any:
    return person.page.get_by_role("link", name="Temporary role: HR manager")


def console_link(person: PortalPerson) -> Any:
    return person.page.get_by_role("link", name="Admin console")


def try_to_add(person: PortalPerson, first_name: str, email: str) -> None:
    """The console's add form, submitted - the caller waits for whatever the backend answers."""
    person.click("Add an employee")
    form = person.page.get_by_role("form", name="Add an employee")
    form.get_by_label("First name").fill(first_name)
    form.get_by_label("Last name").fill("Example")
    form.get_by_label("Work e-mail address").fill(email)
    form.get_by_role("button", name="Add employee", exact=True).click()


def sees_refusal(person: PortalPerson) -> None:
    """The console's answer to a refused action (HTTP 403). It shows the notice "You can't do this" and then asks /me
    again (Stage 7.6). If nothing is left that the console could offer, that re-check replaces the whole console with
    "Access denied", so the notice may be gone before it is looked at. Both are the portal's answer to the same refusal:
    the first of the two to appear is accepted. (That the BACKEND refused is checked by the caller.)"""
    page = person.page
    page.get_by_text("You can't do this", exact=True).or_(
        page.get_by_text("Access denied", exact=True)
    ).first.wait_for(timeout=UI_TIMEOUT_MS)


# --------------------------------------------------------------------------------- the administrator


def waiting(admin: PortalPerson) -> Any:
    return admin.page.get_by_role("region", name="Waiting for a decision")


def running_now(admin: PortalPerson) -> Any:
    return admin.page.get_by_role("region", name="Running now")


def activity(admin: PortalPerson) -> Any:
    return admin.page.get_by_role("list", name="Privileged activity")


def refresh_requests(admin: PortalPerson) -> None:
    admin.click("Refresh requests")
    admin.page.get_by_role("button", name="Refresh requests", exact=True).wait_for(timeout=UI_TIMEOUT_MS)


def approve(admin: PortalPerson, requester: str) -> None:
    admin.page.get_by_role("button", name=f"Approve {requester}'s request", exact=True).click(
        timeout=UI_TIMEOUT_MS
    )


def revoke(admin: PortalPerson, requester: str) -> None:
    admin.page.get_by_role("button", name=f"End {requester}'s temporary role now", exact=True).click(
        timeout=UI_TIMEOUT_MS
    )
    notice(admin, "Temporary role ended")
