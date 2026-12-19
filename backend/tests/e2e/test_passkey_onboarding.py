"""Phase 3.8a: onboarding with REAL WebAuthn ceremonies in a real browser, end to end.

HR (signed in with a real passkey) creates and invites an employee through the API -> the invitation e-mail
reaches Mailpit -> the token from its link is redeemed (the one POST the portal will make, step 3.6) ->
Keycloak e-mails the set-up link -> the employee's browser registers a passkey on Keycloak's own page (virtual
authenticator: real key pair, real attestation, user verification) -> a real OIDC Authorization Code + PKCE
login signs Keycloak's challenge -> the API validates the token, checks auth_time and asks Keycloak whether the
passkey really exists -> the employee becomes active.

Lines starting with "EVIDENCE |" record what Keycloak and the API actually produced (run with -rP to see them).
"""

from __future__ import annotations

import base64
import json
import re
import time
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import text

from tests.e2e.support import PORTAL, Tokens, private_key_variants
from tests.support.keycloak_mail import link_claims, setup_link

pytestmark = pytest.mark.e2e

GONE = "This invitation link is no longer valid."
INVITE_LINK = re.compile(r"(?P<base>https?://\S+?/invite)(?P<rest>[?#]\S*)")
# The employee baseline (D11, step 3.7: every active employee may manage their OWN passkeys; Phase 6: every active
# employee may ASK for a temporary role - asking grants nothing until a company admin approves).
BASELINE = {
    "self:read",
    "self:manage_passkeys",
    "company:read",
    "department:read",
    "employee:read_directory",
    "privileged:request",
}


# ------------------------------------------------------------------ helpers (the API, as HR and the portal use it)


def bearer(tokens: Tokens) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens.access_token}"}


def call(api, method: str, path: str, tokens: Tokens | None = None, *, as_hr=None) -> httpx.Response:
    """An authenticated API call. Assertions look at the RESPONSE, so a failure never prints a token."""
    return api.client.request(method, path, headers=bearer(tokens) if tokens is not None else hr(as_hr))


def status(api, method: str, path: str, tokens: Tokens | None = None, *, as_hr=None) -> int:
    return call(api, method, path, tokens, as_hr=as_hr).status_code


def hr(acme) -> dict[str, str]:
    tokens = acme.hr.sign_in()  # HR's Keycloak session: a fresh access token without a new ceremony
    assert tokens is not None
    return bearer(tokens)


def create_employee(api, acme, mailpit, database, label: str) -> SimpleNamespace:
    email = f"e2e-{label}-{uuid.uuid4().hex[:12]}@test.accesshub.invalid"
    mailpit.watch(email)
    response = api.client.post(
        "/api/v1/employees",
        json={"email": email, "first_name": "E2E", "last_name": label.title()},
        headers=hr(acme),
    )
    assert response.status_code == 201, response.text
    employee_id = uuid.UUID(response.json()["id"])
    with database.superuser.connect() as conn:
        keycloak_user_id = conn.execute(
            text("SELECT keycloak_user_id FROM accesshub.employees WHERE id = :e"), {"e": employee_id}
        ).scalar_one()
    return SimpleNamespace(id=employee_id, email=email, keycloak_user_id=keycloak_user_id)


def _mail_texts(mailpit, email: str, expected: int) -> list[str]:
    return [m["Text"] for m in mailpit.messages_to(email, expected=expected)]


def invite(api, acme, mailpit, employee, *, mails_before: int) -> str:
    """HR sends the invitation; returns the token from the e-mailed link (after checking the link's shape)."""
    response = api.client.post(f"/api/v1/employees/{employee.id}/invitations", headers=hr(acme))
    assert response.status_code == 201, response.text
    tokens = []
    for message in _mail_texts(mailpit, employee.email, mails_before + 1):
        for match in INVITE_LINK.finditer(message):
            assert match.group("base") == f"{PORTAL}/invite" and match.group("rest").startswith(
                "#"
            )  # fragment
            tokens.append(match.group("rest")[1:])
    new = [t for t in tokens if t not in _SEEN_TOKENS]
    assert len(new) == 1, "expected exactly one new invitation link"
    _SEEN_TOKENS.add(new[0])
    return new[0]


_SEEN_TOKENS: set[str] = set()  # links already handed out in this session


def redeem(api, token: str) -> httpx.Response:
    """The portal's one POST. The real rate limit (10/min per address) stays on: wait it out if hit."""
    for _ in range(3):
        response = api.client.post("/api/v1/invitations/redeem", json={"token": token})
        if response.status_code != 429:
            return response
        time.sleep(int(response.headers.get("Retry-After", "10")) + 1)
    return response


def keycloak_links(mailpit, email: str, expected_total: int) -> list[str]:
    return [
        setup_link(t)
        for t in _mail_texts(mailpit, email, expected_total)
        if "/login-actions/action-token" in t
    ]


def employee_row(database, employee_id) -> dict:
    with database.superuser.connect() as conn:
        return dict(
            conn.execute(
                text("SELECT status, activated_at FROM accesshub.employees WHERE id = :e"), {"e": employee_id}
            )
            .mappings()
            .one()
        )


def invitations_of(database, employee_id) -> list[dict]:
    with database.superuser.connect() as conn:
        return [
            dict(r)
            for r in conn.execute(
                text(
                    "SELECT status, redeemed_at, completed_at FROM accesshub.invitations WHERE employee_id = :e"
                    " ORDER BY created_at"
                ),
                {"e": employee_id},
            ).mappings()
        ]


def known_passkeys(database, employee_id) -> list[tuple]:
    with database.superuser.connect() as conn:
        return [
            tuple(r)
            for r in conn.execute(
                text("SELECT credential_id, label FROM accesshub.known_passkeys WHERE employee_id = :e"),
                {"e": employee_id},
            )
        ]


def audit_count(database, action: str, target_id) -> int:
    with database.superuser.connect() as conn:
        return conn.execute(
            text("SELECT count(*) FROM accesshub.audit_events WHERE action = :a AND target_id = :t"),
            {"a": action, "t": target_id},
        ).scalar_one()


def all_employees(database) -> dict:
    with database.superuser.connect() as conn:
        return {
            r.id: (r.status, r.activated_at, r.updated_at)
            for r in conn.execute(
                text("SELECT id, status, activated_at, updated_at FROM accesshub.employees")
            )
        }


def keycloak_credentials(realm, keycloak_user_id) -> list[dict]:
    return realm.api.get(f"/users/{keycloak_user_id}/credentials")


def onboard(api, acme, mailpit, database, personas, label: str, **persona_options):
    """The whole happy path up to (not including) activation. Returns (employee, persona, tokens)."""
    employee = create_employee(api, acme, mailpit, database, label)
    token = invite(api, acme, mailpit, employee, mails_before=0)
    assert redeem(api, token).json() == {"next_step": "check_email"}
    (link,) = keycloak_links(mailpit, employee.email, 2)
    persona = personas(**persona_options)
    assert persona.register_passkey(link) == "registered"
    tokens = persona.sign_in()
    assert tokens is not None
    return employee, persona, tokens


# ------------------------------------------------------------------ Test 1: successful onboarding


def test_a_new_employee_onboards_with_a_real_passkey_and_only_they_change(
    api, acme, beta, mailpit, database, personas, realm
) -> None:
    before = all_employees(database)
    employee = create_employee(api, acme, mailpit, database, "new")
    token = invite(api, acme, mailpit, employee, mails_before=0)

    redeemed = redeem(api, token)
    assert redeemed.status_code == 200 and redeemed.json() == {"next_step": "check_email"}
    (link,) = keycloak_links(mailpit, employee.email, 2)
    claims = link_claims(link)
    assert claims["exp"] - claims["iat"] == 600  # the 10-minute set-up link (D2)
    assert claims["rqac"] == ["webauthn-register-passwordless"] and claims["azp"] == "accesshub-portal"

    person = personas()
    assert person.register_passkey(link) == "registered"  # navigator.credentials.create() on Keycloak's page
    tokens = person.sign_in()  # navigator.credentials.get(): Keycloak's challenge signed by the passkey
    assert tokens is not None
    c = tokens.claims
    assert c["sub"] == str(employee.keycloak_user_id)
    assert c["organization"] == {acme.alias: {"id": str(acme.org_id)}}  # the company, from Keycloak
    redeemed_at = invitations_of(database, employee.id)[0]["redeemed_at"].timestamp()
    print(
        f"EVIDENCE | first login after the set-up link: auth_time - redeemed_at = {c['auth_time'] - redeemed_at:+.1f}s, "
        f"iat - auth_time = {c['iat'] - c['auth_time']}s"
    )
    assert redeemed_at - 60 <= c["auth_time"] <= c["iat"]

    assert status(api, "GET", "/api/v1/me", tokens) == 403  # invited: denied
    activated = call(api, "POST", "/api/v1/activation", tokens)
    assert activated.status_code == 200 and activated.json() == {"status": "active"}

    me = call(api, "GET", "/api/v1/me", tokens)
    assert me.status_code == 200
    assert me.json()["roles"] == [] and set(me.json()["permissions"]) == BASELINE  # activation grants nothing

    row, (invitation,) = employee_row(database, employee.id), invitations_of(database, employee.id)
    assert row["status"] == "active" and invitation["status"] == "completed"
    assert row["activated_at"] == invitation["completed_at"]  # the database clock, one transaction
    (kc,) = keycloak_credentials(realm, employee.keycloak_user_id)
    assert known_passkeys(database, employee.id) == [(kc["id"], "E2E passkey")]  # baseline from Keycloak
    after = all_employees(database)
    assert {e for e in after if after[e] != before.get(e)} == {employee.id}  # nobody else changed

    # Tenant isolation after onboarding: Beta's people are indistinguishable from people who do not exist,
    # for the new employee (directory permission) and for HR alike.
    assert status(api, "GET", f"/api/v1/employees/{beta.employee_id}", tokens) == 404
    assert status(api, "GET", f"/api/v1/employees/{beta.employee_id}", as_hr=acme) == 404


# ------------------------------------------------------------------ Test 2: another identity


def test_another_identity_can_never_finish_someone_elses_onboarding(
    api, acme, mailpit, database, personas, realm
) -> None:
    victim = create_employee(api, acme, mailpit, database, "victim")
    assert redeem(api, (invite(api, acme, mailpit, victim, mails_before=0))).status_code == 200
    (victim_link,) = keycloak_links(mailpit, victim.email, 2)
    other, other_person, other_tokens = onboard(api, acme, mailpit, database, personas, "other")
    assert status(api, "POST", "/api/v1/activation", other_tokens) == 200

    # The victim's set-up link opened in the other person's signed-in browser: Keycloak refuses.
    assert other_person.register_passkey(victim_link) == "different_user"
    assert keycloak_credentials(realm, victim.keycloak_user_id) == []

    # The other person's token only ever acts on its own subject: the victim stays invited.
    again = call(api, "POST", "/api/v1/activation", other_tokens)
    assert again.status_code == 200
    assert employee_row(database, victim.id)["status"] == "invited"
    assert [i["status"] for i in invitations_of(database, victim.id)] == ["redeemed"]
    assert known_passkeys(database, victim.id) == []

    # Even a COPY of the other person's passkey (private key included) signs in as THAT person, never as the
    # victim: Keycloak resolves a passkey to its owner through the credential's user handle.
    thief = personas()
    thief.import_credential(other_person.credentials()[0])
    stolen = thief.sign_in()
    assert stolen is not None and stolen.claims["sub"] == str(other.keycloak_user_id) != str(
        victim.keycloak_user_id
    )


# ------------------------------------------------------------------ Test 3: replay


def test_an_invitation_works_once_and_onboarding_happens_once(api, acme, mailpit, database, personas) -> None:
    employee = create_employee(api, acme, mailpit, database, "replay")
    token = invite(api, acme, mailpit, employee, mails_before=0)

    first, second = redeem(api, token), redeem(api, token)

    assert first.status_code == 200 and second.status_code == 410 and second.json() == {"detail": GONE}
    (link,) = keycloak_links(mailpit, employee.email, 2)  # exactly ONE set-up e-mail
    person = personas()
    assert person.register_passkey(link) == "registered"
    tokens = person.sign_in()
    assert status(api, "POST", "/api/v1/activation", tokens) == 200

    third = redeem(api, token)
    assert third.status_code == 410 and third.json() == {"detail": GONE}
    assert len(keycloak_links(mailpit, employee.email, 2)) == 1
    assert [i["status"] for i in invitations_of(database, employee.id)] == ["completed"]
    assert audit_count(database, "employee.activated", employee.id) == 1  # onboarding happened once


# ------------------------------------------------------------------ Test 4: expired invitation


def test_an_expired_invitation_is_refused_and_changes_nothing(api, acme, mailpit, database, realm) -> None:
    import hashlib
    import secrets

    employee = create_employee(api, acme, mailpit, database, "expired")
    token = secrets.token_urlsafe(32)
    with database.superuser.begin() as conn:  # an invitation whose 30 minutes ran out 10 minutes ago
        conn.execute(
            text(
                "INSERT INTO accesshub.invitations (company_id, employee_id, token_hash, sent_to_email, purpose,"
                " created_by_sub, created_at, expires_at, status) VALUES (:c, :e, :h, :m, 'onboarding', :by,"
                " now() - interval '40 minutes', now() - interval '10 minutes', 'pending')"
            ),
            {"c": acme.company_id, "e": employee.id, "h": hashlib.sha256(token.encode()).digest(),
             "m": employee.email, "by": uuid.uuid4()},
        )  # fmt: skip

    response = redeem(api, token)

    assert response.status_code == 410 and response.json() == {"detail": GONE}
    assert [i["status"] for i in invitations_of(database, employee.id)] == ["expired"]  # closed, fail closed
    assert employee_row(database, employee.id)["status"] == "invited"
    user = realm.api.get(f"/users/{employee.keycloak_user_id}")
    assert user["enabled"] is False and keycloak_credentials(realm, employee.keycloak_user_id) == []
    assert keycloak_links(mailpit, employee.email, 0) == []  # Keycloak sent no set-up link


# ------------------------------------------------------------------ Test 5: no password fallback


def _try_password_in_browser(person, username: str, password: str) -> bool:
    """Type a username and password into whatever Keycloak shows - does any authorization code come back?"""
    state = person.start_login()
    assert not ({"username", "password"} & set(person.input_names()))  # the real login page has neither
    person.page.evaluate(
        """([u, p]) => {
            const f = document.createElement('form'); f.method = 'post';
            f.action = document.querySelector('form').action;
            for (const [k, v] of [['username', u], ['password', p]]) {
                const i = document.createElement('input'); i.name = k; i.value = v; f.appendChild(i);
            }
            document.body.appendChild(f); f.submit();
        }""",
        [username, password],
    )
    person.page.wait_for_timeout(3000)
    return person.callbacks.find(state) is not None


def test_there_is_no_password_fallback_anywhere(api, acme, mailpit, database, personas, realm) -> None:
    employee, person, tokens = onboard(api, acme, mailpit, database, personas, "nopassword")
    assert [c["type"] for c in keycloak_credentials(realm, employee.keycloak_user_id)] == [
        "webauthn-passwordless"
    ]

    # Someone with admin access gives the account a password (e.g. by mistake) BEFORE activation.
    password = "E2e-Password-" + uuid.uuid4().hex  # test-only, inside the temporary realm
    realm.api.request(
        "PUT",
        f"/users/{employee.keycloak_user_id}/reset-password",
        json={"type": "password", "value": password, "temporary": False},
    )

    assert _try_password_in_browser(personas(), employee.email, password) is False  # no code, ever
    grant = httpx.post(
        f"http://localhost:8080/realms/{realm.name}/protocol/openid-connect/token",
        data={"grant_type": "password", "client_id": "accesshub-portal", "username": employee.email,
              "password": password},
        timeout=20, trust_env=False,
    )  # fmt: skip
    assert grant.json().get("error") == "unauthorized_client"
    # ... and activation refuses an account that holds anything but passkeys (fail closed: HR must review).
    refused = call(api, "POST", "/api/v1/activation", tokens)
    assert refused.status_code == 409 and refused.json() == {"detail": "account_needs_review"}
    assert employee_row(database, employee.id)["status"] == "invited"
    assert [i["status"] for i in invitations_of(database, employee.id)] == ["revoked"]


# ------------------------------------------------------------------ Test 6: user verification


def test_user_verification_is_required_at_registration_and_at_sign_in(
    api, acme, mailpit, database, personas, realm
) -> None:
    """Protocol behaviour only: a virtual authenticator's verification is a setting, not a biometric.

    What is tested is Keycloak's POLICY: it asks the browser for user verification (and a discoverable
    credential), so a device that cannot verify the person at all is refused - with a policy that merely
    "prefers" verification that same device would be accepted (checked by mutation). A device that can verify
    but whose verification FAILS is refused by the browser itself, whatever the policy."""
    # 1. A device with no user verification at all: only the policy keeps it out.
    no_uv = create_employee(api, acme, mailpit, database, "uv-none")
    assert redeem(api, invite(api, acme, mailpit, no_uv, mails_before=0)).status_code == 200
    (no_uv_link,) = keycloak_links(mailpit, no_uv.email, 2)
    device_without_uv = personas(can_verify=False)
    assert device_without_uv.register_passkey(no_uv_link) == "error"
    asked = device_without_uv.registration_options
    assert asked["userVerificationRequirement"] == "required" and asked["residentKey"] == "required"
    assert device_without_uv.credentials() == [] and keycloak_credentials(realm, no_uv.keycloak_user_id) == []

    # 2. A device that can verify, but the verification fails: refused, then retried with the same link (K20).
    employee = create_employee(api, acme, mailpit, database, "uv")
    assert redeem(api, invite(api, acme, mailpit, employee, mails_before=0)).status_code == 200
    (link,) = keycloak_links(mailpit, employee.email, 2)
    person = personas(user_verified=False)
    assert person.register_passkey(link) == "error"
    assert person.credentials() == [] and keycloak_credentials(realm, employee.keycloak_user_id) == []

    # Recovery (K20): the same link in the same browser, once the device can verify the person ...
    person.set_user_verified(True)
    assert person.register_passkey(link) == "registered"
    # ... after which the link is used up - for anyone, in any browser (single use).
    assert personas().register_passkey(link) == "expired"
    assert person.sign_in() is not None

    # 3. Sign-in: Keycloak asks for user verification again. The SAME passkey copied to a device that cannot
    #    verify gets no code; neither does a failed verification on the person's own device.
    probe = personas()
    probe.start_login()
    probe.page.wait_for_selector("#authenticateWebAuthnButton")
    assert probe.page_options().get("userVerification") == "required"
    copy_without_uv = personas(can_verify=False)
    copy_without_uv.import_credential(person.credentials()[0])
    assert copy_without_uv.sign_in() is None
    person.set_user_verified(False)
    assert person.sign_in(max_age=0) is None  # a fresh login without user verification gets no code
    person.set_user_verified(True)
    tokens = person.sign_in(max_age=0)
    assert tokens is not None
    assert status(api, "POST", "/api/v1/activation", tokens) == 200


# ------------------------------------------------------------------ Test 7: ownership, and the private key


def _database_text(database) -> str:
    tables = ("companies", "employees", "employee_roles", "departments", "invitations", "known_passkeys",
              "audit_events", "rate_limit_hits", "platform_admins")  # fmt: skip
    with database.superuser.connect() as conn:
        return " ".join(
            conn.execute(
                text(f"SELECT coalesce(string_agg(t::text, ' '), '') FROM accesshub.{t} t")  # noqa: S608 - fixed names
            ).scalar_one()
            for t in tables
        )


def test_the_passkey_belongs_to_its_owner_and_the_private_key_never_leaves_the_browser(
    api, acme, mailpit, database, personas, realm
) -> None:
    employee, person, tokens = onboard(api, acme, mailpit, database, personas, "owner")
    assert status(api, "POST", "/api/v1/activation", tokens) == 200
    (credential,) = person.credentials()

    # Ownership: the authenticator's key is bound to THIS Keycloak user and to the RP "localhost".
    assert base64.b64decode(credential["userHandle"]).decode() == str(employee.keycloak_user_id)
    assert credential["rpId"] == "localhost" and credential["isResidentCredential"] is True
    (kc,) = keycloak_credentials(realm, employee.keycloak_user_id)
    assert kc["type"] == "webauthn-passwordless"
    stored_id = json.loads(kc["credentialData"])["credentialId"]
    assert base64.urlsafe_b64decode(stored_id + "=" * (-len(stored_id) % 4)) == base64.b64decode(
        credential["credentialId"]
    )
    owners = [
        u["id"]
        for u in realm.api.get("/users", max=500, briefRepresentation="true")
        for c in keycloak_credentials(realm, u["id"])
        if c.get("credentialData") and json.loads(c["credentialData"]).get("credentialId") == stored_id
    ]
    assert owners == [str(employee.keycloak_user_id)]  # nobody else holds this credential
    assert known_passkeys(database, employee.id) == [(kc["id"], "E2E passkey")]
    with database.superuser.connect() as conn:
        assert (
            conn.execute(
                text("SELECT count(*) FROM accesshub.known_passkeys WHERE credential_id = :c"),
                {"c": kc["id"]},
            ).scalar_one()
            == 1
        )

    # The private key (known here only because the authenticator is virtual) appears NOWHERE outside it.
    secrets_to_find = private_key_variants(credential["privateKey"])
    places = {
        "AccessHub database": _database_text(database),
        "Keycloak's stored credential and user": json.dumps(
            [kc, realm.api.get(f"/users/{employee.keycloak_user_id}")]
        ),
        "API log": api.log_path.read_text(errors="replace"),
        "e-mails to the employee": " ".join(_mail_texts(mailpit, employee.email, 2)),
        "everything the browser sent": " ".join(
            body.decode(errors="replace") for _, _, body in person.requests
        ),
    }
    for place, content in places.items():
        assert not any(variant in content for variant in secrets_to_find), f"private key found in: {place}"
    api_calls = [url for _, url, _ in person.requests if url.startswith("http://127.0.0.1:8011")]
    assert api_calls == []  # in 3.8a the browser only ever talks to Keycloak (and the callback)
    print(
        f"EVIDENCE | private key searched in {len(places)} places ({len(secrets_to_find)} encodings): not found"
    )


# ------------------------------------------------------------------ Test 8: auth_time (about 65 s)


def test_activation_needs_a_login_after_the_redemption_not_just_a_newer_token(
    api, acme, mailpit, database, personas
) -> None:
    employee, person, old_login = onboard(api, acme, mailpit, database, personas, "fresh")
    first_auth_time = old_login.claims["auth_time"]

    # Let the DATABASE clock move more than 60 s past that login, then HR re-invites and the person redeems.
    with database.superuser.connect() as conn:
        database_now = conn.execute(text("SELECT extract(epoch FROM now())")).scalar_one()
    time.sleep(max(0.0, first_auth_time + 62 - float(database_now)))
    token = invite(api, acme, mailpit, employee, mails_before=2)
    assert redeem(api, token).json() == {"next_step": "sign_in"}  # the passkey already exists
    redeemed_at = invitations_of(database, employee.id)[-1]["redeemed_at"].timestamp()

    refreshed = person.refresh(old_login)  # a brand-new token (new iat) for the OLD authentication
    assert refreshed.claims["iat"] > first_auth_time + 60 and refreshed.claims["auth_time"] == first_auth_time
    stale = call(api, "POST", "/api/v1/activation", refreshed)
    assert stale.status_code == 409 and stale.json() == {"detail": "sign_in_again"}  # auth_time, never iat
    assert employee_row(database, employee.id)["status"] == "invited"
    assert invitations_of(database, employee.id)[-1]["status"] == "redeemed"  # still usable

    fresh = person.sign_in(max_age=0)  # a real re-authentication: the passkey signs a new challenge
    assert fresh is not None and fresh.claims["auth_time"] >= redeemed_at
    print(
        "EVIDENCE | redeemed_at - old auth_time = "
        f"{redeemed_at - first_auth_time:.1f}s (refused); refreshed iat - old auth_time = "
        f"{refreshed.claims['iat'] - first_auth_time}s (iat is NOT used); "
        f"new auth_time - redeemed_at = {fresh.claims['auth_time'] - redeemed_at:+.1f}s (accepted)"
    )
    assert status(api, "POST", "/api/v1/activation", fresh) == 200
