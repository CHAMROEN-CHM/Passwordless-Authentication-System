"""Phase 5: the company administrator's steps in the portal's admin console, and a person's visit to a demo application,
as reusable steps - used by the browser test (tests/e2e_phase5/test_alice_hr_access.py) and by the live demo's
self-test (tests/live_demo.py --phase5 --self-test), so both drive the console exactly the same way.

Every step waits for what the person would see; nothing reads a token. Failure messages name places, never values.
"""

from __future__ import annotations

import re
import time
from types import SimpleNamespace
from typing import Any

from tests.e2e.support import KEYCLOAK
from tests.e2e_portal.support import UI_TIMEOUT_MS, PortalPerson

HR, FINANCE = "http://localhost:8001", "http://localhost:8002"
INVITE_LINK = re.compile(r"https?://\S+?/invite#(?P<token>[A-Za-z0-9_-]+)")


def visit(person: PortalPerson, url: str, *, until: str, timeout: float = 30.0) -> SimpleNamespace:
    """Opens an application page and follows the sign-in. Keycloak's passkey page is answered (once) if it appears -
    `prompted` says whether it did. Returns once the page shows `until`."""
    person.page.goto(url)
    prompted, deadline = False, time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = person.page.url
        try:
            button = person.page.locator("#authenticateWebAuthnButton")
            on_passkey_page = current.startswith(KEYCLOAK) and button.count() > 0
        except Exception:  # noqa: BLE001 - the page is navigating; look again
            on_passkey_page = False
        if on_passkey_page and not prompted:
            prompted = True
            button.click(timeout=15_000)
        elif not current.startswith(KEYCLOAK) and until in person.body_text():
            break
        person.page.wait_for_timeout(200)
    place = re.sub(r"[?#].*", "", person.page.url)
    text_now = person.body_text()
    assert until in text_now, f"expected {until!r}; ended at {place}"
    return SimpleNamespace(prompted=prompted, text=text_now)


def invitation_token(mailpit: Any, email: str) -> str:
    """The token from the ONE invitation e-mail to `email` (never printed)."""
    (message,) = mailpit.messages_to(email, expected=1)
    match = INVITE_LINK.search(message["Text"])
    assert match is not None, "the invitation e-mail has no invitation link"
    return match.group("token")


# ------------------------------------------------------------------------------------------- the console


def notice(admin: PortalPerson, title: str) -> None:
    admin.page.get_by_text(title, exact=True).wait_for(timeout=UI_TIMEOUT_MS)


def hr_section(admin: PortalPerson) -> Any:
    return admin.page.get_by_role("region", name="HR application access")


def sign_in_to_console(admin: PortalPerson) -> None:
    admin.open("/admin")
    admin.expect_heading("Sign in to the admin console")
    admin.sign_in_with_portal_button("Sign in")
    admin.expect_heading("Admin console")
    admin.page.get_by_role("list", name="Employees").wait_for(timeout=UI_TIMEOUT_MS)


def add_employee(
    admin: PortalPerson, *, first_name: str, last_name: str, email: str, job_title: str = ""
) -> None:
    admin.click("Add an employee")
    form = admin.page.get_by_role("form", name="Add an employee")
    form.get_by_label("First name").fill(first_name)
    form.get_by_label("Last name").fill(last_name)
    form.get_by_label("Work e-mail address").fill(email)
    form.get_by_label("Job title (optional)").fill(job_title)
    form.get_by_role("button", name="Add employee", exact=True).click()
    notice(admin, f"{first_name} {last_name} was added")


def send_invitation(admin: PortalPerson) -> None:
    admin.click("Send invitation")
    notice(admin, "Invitation sent")


def select_employee(admin: PortalPerson, name: str) -> None:
    employees = admin.page.get_by_role("list", name="Employees")
    employees.get_by_role("button", name=re.compile(re.escape(name))).click(timeout=UI_TIMEOUT_MS)
    hr_section(admin).wait_for(timeout=UI_TIMEOUT_MS)


def give_hr_access(admin: PortalPerson) -> None:
    """Grant it. The button stays disabled until the console shows the employee as active (rule R5); the click waits
    for that (refresh the list first if the employee has only just activated)."""
    hr_section(admin).get_by_role("button", name="Give HR access", exact=True).click(timeout=UI_TIMEOUT_MS)
    notice(admin, "HR access given")
    hr_section(admin).get_by_text("Access on", exact=True).wait_for(timeout=UI_TIMEOUT_MS)


def remove_hr_access(admin: PortalPerson) -> str:
    """Remove it after the confirmation; returns the confirmation's text (it must explain that every session ends)."""
    hr_section(admin).get_by_role("button", name="Remove HR access…", exact=True).click(timeout=UI_TIMEOUT_MS)
    confirm = admin.page.get_by_role("group", name="Remove HR access?")
    explained = confirm.inner_text()
    confirm.get_by_role("button", name="Remove HR access", exact=True).click()
    notice(admin, "HR access removed")
    hr_section(admin).get_by_text("No access", exact=True).wait_for(timeout=UI_TIMEOUT_MS)
    return explained
