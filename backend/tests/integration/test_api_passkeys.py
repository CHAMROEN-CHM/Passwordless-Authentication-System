"""Step 3.7: passkey management through the REAL app against `accesshub_test`.

Only the token key, the Keycloak admin client (a recording stand-in that states what Keycloak "knows") and the mailer
(recording) are swapped - authorization, tenant filters, RLS, database triggers and audit are the real ones. A fresh
company is seeded for every test that changes state. Real Keycloak calls are tested in test_keycloak_admin_client.py and
end to end in tests/e2e and tests/e2e_portal.
"""

from __future__ import annotations

import time
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import text

from app.mail.mailer import MailDeliveryError
from tests.support.api import api_client, bearer
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer
from tests.support.seed import SeededCompany, seed_company, seed_platform_admin

pytestmark = pytest.mark.integration

MINE = "/api/v1/me/passkeys"
STEP_UP = 'Bearer error="insufficient_user_authentication"'
RESET_BODY = {"reason": "lost_device", "verification_method": "in_person", "ticket_reference": "INC-1042"}


class MailerFailingAfter(RecordingMailer):
    """Delivers the first `ok` messages, then the mail server is unreachable."""

    def __init__(self, ok: int) -> None:
        super().__init__()
        self.ok = ok

    async def send(self, message) -> None:
        if len(self.sent) >= self.ok:
            raise MailDeliveryError("SMTPServerDisconnected")
        await super().send(message)


@pytest.fixture(scope="module")
def api(test_database):
    with api_client(
        test_database.app_settings, keycloak_admin=RecordingKeycloakAdmin(), mailer=RecordingMailer()
    ) as (client, app):
        yield SimpleNamespace(client=client, app=app)


@pytest.fixture
def keycloak(api) -> RecordingKeycloakAdmin:
    api.app.state.keycloak_admin = fake = RecordingKeycloakAdmin()
    return fake


@pytest.fixture
def mail(api) -> RecordingMailer:
    api.app.state.mailer = recorder = RecordingMailer()
    return recorder


@pytest.fixture
def company(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        return seed_company(conn, f"pk{uuid.uuid4().hex[:8]}")


@pytest.fixture(scope="module")
def beta(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        return seed_company(conn, f"pkbeta{uuid.uuid4().hex[:6]}")


# ------------------------------------------------------------------ helpers


def passkey(label: str | None = "Laptop") -> dict:
    return {"id": str(uuid.uuid4()), "label": label}


def in_keycloak(keycloak, company, person: str, *credentials) -> list[dict]:
    employee = company.employees[person]
    keycloak.add_existing_user(employee.keycloak_user_id, employee.email, company.keycloak_org_id)
    keycloak.users[employee.keycloak_user_id].update(
        enabled=True, emailVerified=True, credentials=list(credentials)
    )
    return list(credentials)


def as_(company, person: str, **claims) -> dict[str, str]:
    return bearer(company.employees[person].keycloak_user_id, company, **claims)


def stale(company, person: str) -> dict[str, str]:
    """A valid token whose last real sign-in was 10 minutes ago (step-up needed)."""
    return as_(company, person, auth_time=int(time.time()) - 600)


def reset(api, company, actor: str, target_id, *, headers=None, body=RESET_BODY) -> httpx.Response:
    return api.client.post(
        f"/api/v1/employees/{target_id}/passkeys/reset", headers=headers or as_(company, actor), json=body
    )


def audit(superuser_engine, company, action: str) -> list[dict]:
    with superuser_engine.connect() as su:
        return [
            dict(r)
            for r in su.execute(
                text(
                    "SELECT outcome, target_id, details, reason FROM accesshub.audit_events"
                    " WHERE company_id = :c AND action = :a ORDER BY occurred_at, id"
                ),
                {"c": company.id, "a": action},
            ).mappings()
        ]


def employee_state(superuser_engine, employee_id) -> str:
    with superuser_engine.connect() as su:
        return su.execute(
            text("SELECT status FROM accesshub.employees WHERE id = :e"), {"e": employee_id}
        ).scalar_one()


def known(superuser_engine, employee_id) -> dict[str, bool]:
    """credential id -> still active (removed_at IS NULL)."""
    with superuser_engine.connect() as su:
        return {
            cid: removed is None
            for cid, removed in su.execute(
                text("SELECT credential_id, removed_at FROM accesshub.known_passkeys WHERE employee_id = :e"),
                {"e": employee_id},
            )
        }


def invitations(superuser_engine, employee_id) -> list[tuple[str, str, str]]:
    with superuser_engine.connect() as su:
        return [
            tuple(r)
            for r in su.execute(
                text(
                    "SELECT purpose, status, sent_to_email FROM accesshub.invitations WHERE employee_id = :e"
                    " ORDER BY created_at"
                ),
                {"e": employee_id},
            )
        ]


# ------------------------------------------------------------------ listing


def test_an_employee_lists_only_their_own_passkeys_from_keycloak(api, keycloak, company) -> None:
    mine = in_keycloak(keycloak, company, "employee", passkey("Laptop"), passkey("Phone"), "password")
    in_keycloak(keycloak, company, "hr_manager", passkey("Someone else's"))

    response = api.client.get(MINE, headers=as_(company, "employee"))

    assert response.status_code == 200
    assert sorted(p["id"] for p in response.json()) == sorted(p["id"] for p in mine[:2])  # passkeys only
    assert set(response.json()[0]) == {"id", "label", "created_at"}  # public metadata, nothing else
    me = company.employees["employee"].keycloak_user_id
    assert keycloak.touched_ids() == {me}  # Keycloak was asked about the caller only


def test_the_list_cannot_be_pointed_at_someone_else(api, keycloak, company) -> None:
    in_keycloak(keycloak, company, "employee", passkey())
    other = company.employees["hr_manager"]
    for attempt in (f"{MINE}?employee_id={other.id}", f"{MINE}?sub={other.keycloak_user_id}"):
        assert api.client.get(attempt, headers=as_(company, "employee")).status_code == 200
    assert other.keycloak_user_id not in keycloak.touched_ids()


@pytest.mark.parametrize("who", ["invited", "suspended", "offboarded"])
def test_people_who_are_not_active_cannot_manage_passkeys(api, keycloak, company, who) -> None:
    headers = as_(company, who)
    assert api.client.get(MINE, headers=headers).status_code == 403
    assert api.client.post(f"{MINE}/sync", headers=headers).status_code == 403
    assert api.client.delete(f"{MINE}/{uuid.uuid4()}", headers=headers).status_code == 403
    assert keycloak.calls == []


def test_a_platform_administrator_has_no_tenant_passkeys(api, keycloak, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        admin = seed_platform_admin(conn)
    assert api.client.get(MINE, headers=bearer(admin)).status_code == 403
    assert api.client.post(f"{MINE}/sync", headers=bearer(admin)).status_code == 403
    assert keycloak.calls == []


def test_company_admins_and_it_see_passkey_metadata_hr_and_employees_do_not(api, keycloak, company) -> None:
    in_keycloak(keycloak, company, "employee", passkey("Laptop"))
    target = company.employees["employee"].id
    for person, expected in (
        ("company_admin", 200),
        ("it_admin", 200),
        ("hr_manager", 403),
        ("employee", 403),
    ):
        response = api.client.get(f"/api/v1/employees/{target}/passkeys", headers=as_(company, person))
        assert response.status_code == expected, person
    unknown = api.client.get(f"/api/v1/employees/{uuid.uuid4()}/passkeys", headers=as_(company, "it_admin"))
    assert unknown.status_code == 404


# ------------------------------------------------------------------ sync


def test_sync_records_new_passkeys_audits_and_notifies_the_owner(
    api, keycloak, mail, company, superuser_engine
):
    employee = company.employees["employee"]
    seeded = company.passkeys["employee"]  # recorded at activation
    new = passkey("Phone")
    in_keycloak(keycloak, company, "employee", {"id": seeded, "label": "Seeded laptop"}, new)

    response = api.client.post(f"{MINE}/sync", headers=as_(company, "employee"))

    assert response.status_code == 200
    assert response.json()["added"] == 1 and response.json()["removed"] == 0
    assert known(superuser_engine, employee.id) == {seeded: True, new["id"]: True}
    events = audit(superuser_engine, company, "credential.added")
    assert [e["details"]["passkey_id"] for e in events] == [new["id"]]
    assert [m["To"] for m in mail.sent] == [employee.email]
    assert "Phone" in mail.sent[0].get_content()

    again = api.client.post(f"{MINE}/sync", headers=as_(company, "employee"))
    assert again.json()["added"] == 0 and len(mail.sent) == 1  # idempotent: nothing new, no second e-mail


def test_sync_marks_passkeys_that_vanished_from_keycloak(
    api, keycloak, mail, company, superuser_engine
) -> None:
    employee = company.employees["employee"]
    in_keycloak(keycloak, company, "employee", passkey("Only one now"))

    response = api.client.post(f"{MINE}/sync", headers=as_(company, "employee"))

    assert response.json()["removed"] == 1
    assert known(superuser_engine, employee.id)[company.passkeys["employee"]] is False  # kept, marked removed
    reasons = [e["details"]["reason"] for e in audit(superuser_engine, company, "credential.removed")]
    assert reasons == ["not_in_keycloak"]


def test_a_new_passkey_is_recorded_only_once_its_owner_was_notified(api, keycloak, company, superuser_engine):
    employee = company.employees["employee"]
    new = passkey("Unannounced")
    in_keycloak(keycloak, company, "employee", {"id": company.passkeys["employee"], "label": "x"}, new)
    api.app.state.mailer = failing = RecordingMailer()
    failing.fail = True

    response = api.client.post(f"{MINE}/sync", headers=as_(company, "employee"))

    assert response.status_code == 503
    assert new["id"] not in known(
        superuser_engine, employee.id
    )  # the next sync will notice (and notify) again
    assert [e["outcome"] for e in audit(superuser_engine, company, "credential.added")] == ["failure"]


# ------------------------------------------------------------------ removal


def test_removing_a_passkey_needs_a_recent_sign_in(api, keycloak, company) -> None:
    first, _second = in_keycloak(keycloak, company, "employee", passkey("A"), passkey("B"))

    response = api.client.delete(f"{MINE}/{first['id']}", headers=stale(company, "employee"))

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith(STEP_UP)
    assert "max_age=300" in response.headers["WWW-Authenticate"]
    assert "delete_credential" not in keycloak.operations()


def test_the_step_up_challenge_is_readable_by_the_portal_across_origins(api, keycloak, company) -> None:
    in_keycloak(keycloak, company, "employee", passkey("A"), passkey("B"))
    headers = {**stale(company, "employee"), "Origin": "http://localhost:5173"}
    response = api.client.delete(f"{MINE}/{uuid.uuid4()}", headers=headers)
    assert response.status_code == 401
    assert "www-authenticate" in response.headers.get("access-control-expose-headers", "").lower()


def test_removing_a_passkey_deletes_it_in_keycloak_audits_and_notifies(
    api, keycloak, mail, company, superuser_engine
):
    employee = company.employees["employee"]
    seeded = {"id": company.passkeys["employee"], "label": "Seeded laptop"}
    in_keycloak(keycloak, company, "employee", seeded, passkey("Phone"))

    response = api.client.delete(f"{MINE}/{seeded['id']}", headers=as_(company, "employee"))

    assert response.status_code == 204
    assert ("delete_credential", (employee.keycloak_user_id, seeded["id"])) in keycloak.calls
    assert known(superuser_engine, employee.id)[seeded["id"]] is False
    (event,) = audit(superuser_engine, company, "credential.removed")
    assert event["details"] == {
        "passkey_id": seeded["id"],  # the public Keycloak id (keys named "credential..." are redacted)
        "label": "Seeded laptop",
        "reason": "removed_by_owner",
        # R-M2: this test token carries no `sid`, so EVERY session was ended (fail safe; see test_api_hardening)
        "other_devices_signed_out": "all",
        "requesting_device_kept": False,
    }
    assert [m["To"] for m in mail.sent] == [employee.email] and "Seeded laptop" in mail.sent[0].get_content()


def test_the_last_passkey_cannot_be_removed(api, keycloak, company) -> None:
    (only,) = in_keycloak(keycloak, company, "employee", passkey("Only"))
    response = api.client.delete(f"{MINE}/{only['id']}", headers=as_(company, "employee"))
    assert response.status_code == 409
    assert "delete_credential" not in keycloak.operations()


def test_another_persons_passkey_is_simply_not_found(api, keycloak, company, beta) -> None:
    in_keycloak(keycloak, company, "employee", passkey("Mine"), passkey("Also mine"))
    (colleague,) = in_keycloak(keycloak, company, "hr_manager", passkey("Colleague"))
    other_company = beta.passkeys["employee"]
    for credential_id in (colleague["id"], other_company, str(uuid.uuid4())):
        response = api.client.delete(f"{MINE}/{credential_id}", headers=as_(company, "employee"))
        assert response.status_code == 404, credential_id
    assert "delete_credential" not in keycloak.operations()


def test_a_credential_id_must_be_a_keycloak_id(api, keycloak, company) -> None:
    in_keycloak(keycloak, company, "employee", passkey(), passkey())
    for bad in ("not-a-uuid", "..%2F..%2Fusers", "x" * 300):
        assert api.client.delete(f"{MINE}/{bad}", headers=as_(company, "employee")).status_code in (404, 422)
    assert "delete_credential" not in keycloak.operations()


def test_keycloak_failure_during_removal_changes_nothing(
    api, keycloak, mail, company, superuser_engine
) -> None:
    employee = company.employees["employee"]
    seeded = {"id": company.passkeys["employee"], "label": "Seeded laptop"}
    in_keycloak(keycloak, company, "employee", seeded, passkey("Phone"))
    keycloak.fail_on.add("delete_credential")

    response = api.client.delete(f"{MINE}/{seeded['id']}", headers=as_(company, "employee"))

    assert response.status_code == 503
    assert "Keycloak" not in response.text and "outage" not in response.text
    assert known(superuser_engine, employee.id)[seeded["id"]] is True
    assert [e["outcome"] for e in audit(superuser_engine, company, "credential.removed")] == ["failure"]
    assert mail.sent == []


# ------------------------------------------------------------------ IT reset


def test_it_resets_an_employees_passkeys_safely_and_completely(
    api, keycloak, mail, company, superuser_engine
):
    employee = company.employees["employee"]
    seeded = {"id": company.passkeys["employee"], "label": "Seeded laptop"}
    phone = passkey("Phone")
    in_keycloak(keycloak, company, "employee", seeded, phone)
    colleague = company.employees["hr_manager"]  # someone else in the SAME company, with a recorded passkey
    colleagues_passkey = str(uuid.uuid4())
    with superuser_engine.begin() as su:
        su.execute(
            text(
                "INSERT INTO accesshub.known_passkeys (company_id, employee_id, credential_id, label)"
                " VALUES (:c, :e, :k, 'Colleague laptop')"
            ),
            {"c": company.id, "e": colleague.id, "k": colleagues_passkey},
        )

    response = reset(api, company, "it_admin", employee.id)

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "invited" and response.json()["passkeys_removed"] == 2
    # Keycloak: locked, signed out everywhere, every passkey deleted - in that order, and only for this person.
    target = employee.keycloak_user_id
    assert keycloak.operations() == [
        "set_user_enabled", "logout_user", "passkey_inventory", "delete_credential", "delete_credential",
    ]  # fmt: skip
    assert keycloak.calls[0] == ("set_user_enabled", (target, False))
    deleted = sorted(args[1] for name, args in keycloak.calls if name == "delete_credential")
    assert deleted == sorted([seeded["id"], phone["id"]])
    assert keycloak.users[target]["credentials"] == []
    assert keycloak.touched_ids() == {target}
    # Database: invited again, old passkeys closed, a new passkey_reset invitation to the address on record.
    assert employee_state(superuser_engine, employee.id) == "invited"
    assert all(active is False for active in known(superuser_engine, employee.id).values())
    assert known(superuser_engine, colleague.id) == {
        colleagues_passkey: True
    }  # nobody else's record is touched
    assert invitations(superuser_engine, employee.id)[-1] == ("passkey_reset", "pending", employee.email)
    # Two e-mails to the address on record: the new link, and a separate notice naming the ticket.
    assert [m["To"] for m in mail.sent] == [employee.email, employee.email]
    assert "/invite#" in mail.sent[0].get_content()
    notice = mail.sent[1].get_content()
    assert "INC-1042" in notice and "/invite#" not in notice
    # Audit: who, the verification record, and the notification - never a token or a link.
    (event,) = audit(superuser_engine, company, "credential.reset")
    assert event["details"]["ticket_reference"] == "INC-1042"
    assert (
        event["details"]["verification_method"] == "in_person" and event["details"]["reason"] == "lost_device"
    )
    assert event["details"]["previous_status"] == "active" and event["details"]["passkeys_deleted"] == 2
    assert len(audit(superuser_engine, company, "credential.reset_notified")) == 1
    everything = str(audit(superuser_engine, company, "credential.reset")) + str(
        audit(superuser_engine, company, "invitation.created")
    )
    assert "/invite#" not in everything and "token" not in everything.lower()


def test_every_passkey_is_deleted_whatever_their_number(api, keycloak, mail, company) -> None:
    employee = company.employees["employee"]
    keys = in_keycloak(keycloak, company, "employee", *(passkey(f"Key {i}") for i in range(4)), "password")

    assert reset(api, company, "company_admin", employee.id).status_code == 200

    deleted = sorted(args[1] for name, args in keycloak.calls if name == "delete_credential")
    assert deleted == sorted(k["id"] for k in keys[:4])  # the four passkeys, never the password
    assert keycloak.users[employee.keycloak_user_id]["credentials"] == ["password"]  # passkeys only


def test_the_reset_needs_a_recent_sign_in(api, keycloak, mail, company, superuser_engine) -> None:
    employee = company.employees["employee"]
    in_keycloak(keycloak, company, "employee", passkey())

    response = reset(api, company, "it_admin", employee.id, headers=stale(company, "it_admin"))

    assert response.status_code == 401 and response.headers["WWW-Authenticate"].startswith(STEP_UP)
    assert keycloak.calls == [] and mail.sent == []
    assert employee_state(superuser_engine, employee.id) == "active"


@pytest.mark.parametrize(
    ("actor", "target", "status", "rule"),
    [
        ("it_admin", "it_admin", 403, "rule_r2_self_passkey_reset"),  # not yourself (R2)
        ("company_admin", "company_admin", 403, "rule_r2_self_passkey_reset"),
        ("it_admin", "company_admin", 403, "rule_r3_company_admin_target"),  # only a CA resets a CA (R3)
        ("hr_manager", "employee", 403, None),  # HR has no credential:reset (D11)
        ("employee", "hr_manager", 403, None),
    ],
)
def test_who_may_not_reset(
    api, keycloak, mail, company, superuser_engine, actor, target, status, rule
) -> None:
    in_keycloak(keycloak, company, target, passkey())
    victim = company.employees[target]

    response = reset(api, company, actor, victim.id)

    assert response.status_code == status
    assert keycloak.calls == [] and mail.sent == []
    assert employee_state(superuser_engine, victim.id) == "active"
    if rule:
        reasons = [e["reason"] for e in audit(superuser_engine, company, "authz.denied")]
        assert rule in reasons


def test_a_company_admin_may_reset_another_company_admin(
    api, keycloak, mail, company, superuser_engine
) -> None:
    with superuser_engine.begin() as conn:  # a second active company admin (so R4 keeps one)
        conn.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'company_admin', :by)"
            ),
            {"c": company.id, "e": company.employees["it_admin"].id, "by": uuid.uuid4()},
        )
    in_keycloak(keycloak, company, "company_admin", passkey())
    response = reset(api, company, "it_admin", company.employees["company_admin"].id)
    assert response.status_code == 200, response.text  # it_admin now also holds company_admin


@pytest.mark.parametrize("who", ["suspended", "offboarded"])
def test_only_active_or_invited_people_can_be_reset(api, keycloak, mail, company, who) -> None:
    response = reset(api, company, "it_admin", company.employees[who].id)
    assert response.status_code == 409
    assert keycloak.calls == [] and mail.sent == []


def test_an_invited_person_can_be_reset_too(api, keycloak, mail, company, superuser_engine) -> None:
    employee = company.employees["invited"]
    in_keycloak(keycloak, company, "invited", passkey("Registered, never activated"))

    assert reset(api, company, "it_admin", employee.id).status_code == 200

    rows = invitations(superuser_engine, employee.id)
    assert rows[-1][:2] == ("passkey_reset", "pending") and ("onboarding", "revoked") in [r[:2] for r in rows]


@pytest.mark.parametrize(
    "body",
    [
        {**RESET_BODY, "reason": "because"},
        {**RESET_BODY, "verification_method": "email"},
        {**RESET_BODY, "ticket_reference": ""},
        {**RESET_BODY, "ticket_reference": "INC 1042\nBcc: x"},
        {**RESET_BODY, "ticket_reference": "x" * 65},
        {k: v for k, v in RESET_BODY.items() if k != "ticket_reference"},
        {**RESET_BODY, "send_to": "attacker@example.test"},  # the address on record only
        None,
    ],
)
def test_the_verification_record_is_required_and_strict(api, keycloak, mail, company, body) -> None:
    response = reset(api, company, "it_admin", company.employees["employee"].id, body=body)
    assert response.status_code == 422
    assert keycloak.calls == [] and mail.sent == []


def test_keycloak_failure_during_a_reset_leaves_fewer_rights_never_more(
    api, keycloak, mail, company, superuser_engine
):
    employee = company.employees["employee"]
    in_keycloak(keycloak, company, "employee", passkey("A"), passkey("B"))
    keycloak.fail_on.add("delete_credential")

    response = reset(api, company, "it_admin", employee.id)

    assert response.status_code == 503
    assert keycloak.users[employee.keycloak_user_id]["enabled"] is False  # already locked out: fewer rights
    assert employee_state(superuser_engine, employee.id) == "active"  # the database part never happened
    assert mail.sent == []
    assert [e["outcome"] for e in audit(superuser_engine, company, "credential.reset")] == ["failure"]

    keycloak.fail_on.clear()  # IT simply runs it again
    assert reset(api, company, "it_admin", employee.id).status_code == 200
    assert employee_state(superuser_engine, employee.id) == "invited"


def test_a_failed_notice_e_mail_undoes_the_database_part(api, keycloak, company, superuser_engine) -> None:
    employee = company.employees["employee"]
    in_keycloak(keycloak, company, "employee", passkey())
    api.app.state.mailer = MailerFailingAfter(ok=1)  # the invitation goes out, the notice does not

    response = reset(api, company, "it_admin", employee.id)

    assert response.status_code == 503
    assert employee_state(superuser_engine, employee.id) == "active"
    assert ("passkey_reset", "pending", employee.email) not in invitations(superuser_engine, employee.id)
    assert [e["outcome"] for e in audit(superuser_engine, company, "credential.reset_notified")] == [
        "failure"
    ]
    assert keycloak.users[employee.keycloak_user_id]["enabled"] is False  # still locked: fewer rights


def test_a_reset_person_can_be_onboarded_again(api, keycloak, mail, company, superuser_engine) -> None:
    """The new invitation is an ordinary one: redeeming it hands over to Keycloak as at first onboarding."""
    employee = company.employees["employee"]
    in_keycloak(keycloak, company, "employee", passkey("Lost phone"))
    assert reset(api, company, "it_admin", employee.id).status_code == 200
    (link,) = [line for line in mail.links()]
    token = link.split("#", 1)[1]

    redeemed = api.client.post("/api/v1/invitations/redeem", json={"token": token})

    assert redeemed.status_code == 200 and redeemed.json() == {"next_step": "check_email"}
    user = keycloak.users[employee.keycloak_user_id]
    assert user["enabled"] is True and user["requiredActions"] == ["webauthn-register-passwordless"]
    assert keycloak.setup_emails[-1]["user_id"] == employee.keycloak_user_id
