"""Step 3.7 with REAL passkeys: Chromium's virtual authenticator on Keycloak's own pages, the real API, a temporary
realm (Phase 3.8a infrastructure, unchanged rules: test database only, one temporary realm, Mailpit only).

* IT reset: every passkey deleted in Keycloak, every session ended, the account locked; the old passkey can no longer
  sign in (P3-T10) and the old refresh token is dead; the new `passkey_reset` link onboards the person again.
* Self-service: a second passkey added through Keycloak's own ceremony (`kc_action`, a second device), recorded by
  sync with an e-mail to the owner; removed again with a fresh sign-in (it can no longer sign in); the last passkey is
  refused; another person's credential id is a 404 against the real Keycloak.

What is NOT shown here (covered with forged tokens in tests/integration/test_api_passkeys.py): a STALE sign-in
(`auth_time` older than 5 minutes) - a real one would need a 5-minute wait per test.
"""

from __future__ import annotations

import re
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import text

from tests.e2e.conftest import keycloak_person, send_setup_email
from tests.e2e.support import Persona
from tests.e2e.test_passkey_onboarding import (
    INVITE_LINK,
    audit_count,
    bearer,
    employee_row,
    keycloak_credentials,
    keycloak_links,
    onboard,
    redeem,
    status,
)
from tests.support.keycloak_mail import setup_link

pytestmark = pytest.mark.e2e

RESET_BODY = {
    "reason": "lost_device",
    "verification_method": "video_call_with_id",
    "ticket_reference": "E2E-37",
}
ADD_PASSKEY = "webauthn-register-passwordless"


@pytest.fixture(scope="module")
def it(database, realm, mailpit, browser, callbacks, acme):
    """Acme's IT admin, with a REAL passkey (registered through Keycloak's e-mailed link, like HR)."""
    person = keycloak_person(realm, mailpit, acme.org_id, "it")
    employee_id = uuid.uuid4()
    with database.superuser.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO accesshub.employees (id, company_id, keycloak_user_id, email, first_name, last_name,"
                " status) VALUES (:id, :c, :sub, :email, 'E2E', 'It', 'active')"
            ),
            {"id": employee_id, "c": acme.company_id, "sub": person.keycloak_user_id, "email": person.email},
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'it_admin', :sub)"
            ),
            {"c": acme.company_id, "e": employee_id, "sub": person.keycloak_user_id},
        )
    send_setup_email(realm, person.keycloak_user_id)
    persona = Persona(browser, realm.name, callbacks)
    try:
        assert (
            persona.register_passkey(setup_link(mailpit.messages_to(person.email)[0]["Text"])) == "registered"
        )
        yield SimpleNamespace(persona=persona, employee_id=employee_id)
    finally:
        persona.close()


def activate(api, tokens) -> None:
    assert status(api, "POST", "/api/v1/activation", tokens) == 200


def subjects(mailpit, email: str, expected: int) -> list[str]:
    return [m["Subject"] for m in mailpit.messages_to(email, expected=expected)]


def my_passkeys(api, tokens) -> list[dict]:
    response = api.client.get("/api/v1/me/passkeys", headers=bearer(tokens))
    assert response.status_code == 200
    return response.json()


# ------------------------------------------------------------------ IT reset


def test_an_it_reset_revokes_every_passkey_and_session_then_the_person_onboards_again(
    api, acme, it, mailpit, database, personas, realm
) -> None:
    employee, persona, tokens = onboard(api, acme, mailpit, database, personas, "itreset")
    activate(api, tokens)
    assert employee_row(database, employee.id)["status"] == "active"
    original_link = keycloak_links(mailpit, employee.email, 2)

    it_tokens = it.persona.sign_in(max_age=0)  # a FRESH passkey sign-in (step-up: auth_time < 5 min)
    assert it_tokens is not None
    response = api.client.post(
        f"/api/v1/employees/{employee.id}/passkeys/reset", json=RESET_BODY, headers=bearer(it_tokens)
    )

    assert response.status_code == 200, response.text
    assert response.json()["passkeys_removed"] == 1
    # Keycloak: no credential left, the account locked.
    assert keycloak_credentials(realm, employee.keycloak_user_id) == []
    assert realm.api.get(f"/users/{employee.keycloak_user_id}")["enabled"] is False
    # P3-T10: the old passkey cannot sign in any more ...
    assert persona.sign_in(max_age=0, timeout=15) is None
    # ... the old session is over (its refresh token is refused) ...
    with pytest.raises(httpx.HTTPStatusError):
        persona.refresh(tokens)
    # ... and the old access token no longer opens the API (the person is `invited` again).
    assert status(api, "GET", "/api/v1/me", tokens) == 403
    assert employee_row(database, employee.id)["status"] == "invited"
    assert audit_count(database, "credential.reset", employee.id) == 1

    # Two e-mails to the address on record: a new link, and a notice naming the ticket.
    assert set(subjects(mailpit, employee.email, 4)) >= {
        "Set up a new AccessHub passkey",
        "Your AccessHub passkeys were reset",
    }
    texts = [m["Text"] for m in mailpit.messages_to(employee.email, expected=4)]
    (notice,) = [t for t in texts if "were reset" in t]
    assert "E2E-37" in notice and "/invite#" not in notice
    (new_link,) = [
        m.group("rest")[1:]
        for t in texts
        if "has reset your AccessHub passkeys" in t
        for m in INVITE_LINK.finditer(t)
    ]

    # The person onboards again with the ordinary flow: redeem -> Keycloak link -> new passkey -> activation.
    assert redeem(api, new_link).json() == {"next_step": "check_email"}
    (setup,) = [link for link in keycloak_links(mailpit, employee.email, 5) if link not in original_link]
    assert persona.register_passkey(setup) == "registered"
    fresh = persona.sign_in()
    assert fresh is not None
    activate(api, fresh)
    assert employee_row(database, employee.id)["status"] == "active"
    assert len(keycloak_credentials(realm, employee.keycloak_user_id)) == 1


# ------------------------------------------------------------------ self-service


def test_self_service_add_sync_and_remove_with_real_passkeys(
    api, acme, it, mailpit, database, personas, realm
):
    employee, persona, tokens = onboard(api, acme, mailpit, database, personas, "selfsvc")
    activate(api, tokens)
    (first,) = my_passkeys(api, tokens)

    # Add a second passkey through Keycloak's own ceremony, on a SECOND device (a fresh authenticator).
    held: list[dict] = []
    added = persona.sign_in(
        kc_action=ADD_PASSKEY, before_register=lambda: held.extend(persona.replace_authenticator())
    )
    assert added is not None and len(held) == 1, persona.body_text()[:400]  # Keycloak's page text if not
    both = my_passkeys(api, added)
    assert len(both) == 2 and len(keycloak_credentials(realm, employee.keycloak_user_id)) == 2
    (second,) = [p for p in both if p["id"] != first["id"]]

    # Sync records it and tells the owner.
    synced = api.client.post("/api/v1/me/passkeys/sync", headers=bearer(added))
    assert synced.status_code == 200 and synced.json()["added"] == 1
    assert "A passkey was added to your AccessHub account" in subjects(mailpit, employee.email, 3)
    assert audit_count(database, "credential.added", employee.id) == 1

    # Someone else naming this passkey: 404 from the real Keycloak, and it stays.
    it_tokens = it.persona.sign_in(max_age=0)
    response = api.client.delete(f"/api/v1/me/passkeys/{second['id']}", headers=bearer(it_tokens))
    assert response.status_code == 404
    assert len(keycloak_credentials(realm, employee.keycloak_user_id)) == 2

    # The owner removes it after a fresh sign-in (with that very device) ...
    fresh = persona.sign_in(max_age=0)
    assert fresh is not None
    removed = api.client.delete(f"/api/v1/me/passkeys/{second['id']}", headers=bearer(fresh))
    assert removed.status_code == 204, removed.text
    assert [c["id"] for c in keycloak_credentials(realm, employee.keycloak_user_id)] == [first["id"]]
    assert "A passkey was removed from your AccessHub account" in subjects(mailpit, employee.email, 4)
    # ... after which that device can no longer sign in, while the first one still can.
    assert persona.sign_in(max_age=0, timeout=15) is None
    persona.replace_authenticator()
    persona.import_credential(held[0])
    last = persona.sign_in(max_age=0)
    assert last is not None

    # The last passkey is protected.
    refused = api.client.delete(f"/api/v1/me/passkeys/{first['id']}", headers=bearer(last))
    assert refused.status_code == 409
    assert len(keycloak_credentials(realm, employee.keycloak_user_id)) == 1
    assert re.fullmatch(
        r"[0-9a-f-]{36}", first["id"]
    )  # Keycloak's credential ids are UUIDs (the route's type)
