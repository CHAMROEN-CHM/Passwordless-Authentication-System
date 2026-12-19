"""Phase 7: the portal steps of temporary PERMISSIONS (ADR-0017) as reusable steps - the employee's permission picker on
the account page, and what differs for a permission grant in the company administrator's panel. Everything else is the
Phase 6 step (tests/e2e_phase6/journey.py), unchanged.

Every step waits for what the person would see; nothing reads a token. Failure messages name places, never values.
"""

from __future__ import annotations

import re
from typing import Any

from tests.e2e_phase5.journey import notice
from tests.e2e_portal.support import UI_TIMEOUT_MS, PortalPerson

# ------------------------------------------------------------------------------------------ the employee


def ask_for_permissions(person: PortalPerson, permissions: list[str], *, minutes: int, reason: str) -> str:
    """ "Specific permissions" in the HR group: tick exactly `permissions`, send. Returns what the form's "You will
    receive" box said just before sending (the server's answer is checked separately)."""
    form = person.page.get_by_role("form", name="Ask for temporary access")
    form.wait_for(timeout=UI_TIMEOUT_MS)
    form.get_by_role("radio", name="Specific permissions", exact=True).check()
    form.get_by_role("radio", name="HR permissions", exact=True).check()
    for name in permissions:
        form.get_by_role("checkbox", name=re.compile(re.escape(name))).check()
    summary = form.get_by_role("group", name="You will receive").inner_text()
    form.get_by_label("For how long").select_option(str(minutes))
    form.get_by_label("Reason").fill(reason)
    form.get_by_role("button", name="Ask for access", exact=True).click()
    notice(person, "Request sent")
    person.page.get_by_role("region", name="Your open request").wait_for(timeout=UI_TIMEOUT_MS)
    return summary


def requested_permissions(person: PortalPerson) -> str:
    """The open request's own list (the server's stored list, as the portal shows it)."""
    return person.page.get_by_role("list", name="Requested permissions").inner_text()


def badge(person: PortalPerson, count: int) -> Any:
    return person.page.get_by_role("link", name=f"Temporary: {count} permissions")


def send_once_instead(person: PortalPerson, original_url: str, *, method: str, url: str) -> None:
    """The person's NEXT `GET original_url` leaves the browser as `method url` instead: a request the portal never
    offers, sent with the person's own session - as a hand-made request would be. The test never sees the token (the
    browser adds it; only the request line changes). Call `person.page.unroute(original_url)` afterwards."""
    done: list[bool] = []

    def rewrite(route: Any) -> None:
        if route.request.method == "GET" and not done:
            done.append(True)
            route.continue_(url=url, method=method)
        else:
            route.continue_()

    person.page.route(original_url, rewrite)


# --------------------------------------------------------------------------------- the administrator


def end_permission_grant(admin: PortalPerson, requester: str) -> None:
    admin.page.get_by_role("button", name=f"End {requester}'s temporary role now", exact=True).click(
        timeout=UI_TIMEOUT_MS
    )
    notice(admin, "Temporary permissions ended")
