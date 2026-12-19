"""Phase 3.5d: POST /api/v1/activation through the REAL app against `accesshub_test`.

Only the token key and the Keycloak admin client are swapped (a recording stand-in), so each test can
state exactly what Keycloak "knows". Every person is created fresh for the test that uses them.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import text

from app.main import create_app
from tests.support.api import api_client, bearer, trust_test_tokens
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.seed import (
    SeededCompany,
    SeededEmployee,
    seed_company,
    seed_invitation,
    seed_invited_employee,
)
from tests.support.tokens import REMOVE
from tests.unit.test_route_guards import PUBLIC_API_ROUTES, _api_routes

pytestmark = pytest.mark.integration

ACTIVATION = "/api/v1/activation"
PASSKEY = {"id": "cred-1", "label": "Work laptop"}


@pytest.fixture(scope="module")
def world(superuser_engine) -> SimpleNamespace:
    with superuser_engine.begin() as conn:
        return SimpleNamespace(acme=seed_company(conn, "acme"), beta=seed_company(conn, "beta"))


@pytest.fixture(scope="module")
def api(test_database):
    with api_client(test_database.app_settings, keycloak_admin=RecordingKeycloakAdmin()) as (client, app):
        yield SimpleNamespace(client=client, app=app)


@pytest.fixture
def keycloak(api) -> RecordingKeycloakAdmin:
    api.app.state.keycloak_admin = fake = RecordingKeycloakAdmin()
    return fake


# ------------------------------------------------------------------ helpers


def person(superuser_engine, company: SeededCompany, invitation: str | None = "redeemed") -> SeededEmployee:
    label = f"p{uuid.uuid4().hex[:10]}"
    with superuser_engine.begin() as conn:
        employee = seed_invited_employee(conn, company, label)
        if invitation:
            seed_invitation(conn, company, label, status=invitation)
    return employee


def in_keycloak(
    keycloak, employee, company, *, credentials=(PASSKEY,), enabled=True, email: str | None = None
) -> None:
    keycloak.add_existing_user(employee.keycloak_user_id, email or employee.email, company.keycloak_org_id)
    keycloak.users[employee.keycloak_user_id].update(
        enabled=enabled, emailVerified=True, credentials=list(credentials)
    )


def activate(api, employee, company, *, body=None, **claims) -> httpx.Response:
    return api.client.post(
        ACTIVATION, headers=bearer(employee.keycloak_user_id, company, **claims), json=body
    )


def state(superuser_engine, employee) -> dict:
    with superuser_engine.connect() as su:
        status, activated_at = su.execute(
            text("SELECT status, activated_at FROM accesshub.employees WHERE id = :e"), {"e": employee.id}
        ).one()
        invitation = su.execute(
            text(
                "SELECT status, redeemed_at, completed_at FROM accesshub.invitations WHERE employee_id = :e"
                " ORDER BY created_at DESC LIMIT 1"
            ),
            {"e": employee.id},
        ).one_or_none()
        passkeys = su.execute(
            text(
                "SELECT credential_id, label FROM accesshub.known_passkeys WHERE employee_id = :e ORDER BY 1"
            ),
            {"e": employee.id},
        ).all()
        roles = su.execute(
            text("SELECT count(*) FROM accesshub.employee_roles WHERE employee_id = :e"), {"e": employee.id}
        ).scalar_one()
    return {
        "status": status,
        "activated_at": activated_at,
        "invitation": invitation.status if invitation else None,
        "redeemed_at": invitation.redeemed_at if invitation else None,
        "completed_at": invitation.completed_at if invitation else None,
        "passkeys": [tuple(p) for p in passkeys],
        "roles": roles,
    }


def audit(superuser_engine, employee) -> list[tuple[str, str, str | None]]:
    with superuser_engine.connect() as su:
        return [
            tuple(r)
            for r in su.execute(
                text(
                    "SELECT action, outcome, reason FROM accesshub.audit_events WHERE actor_sub = :s"
                    " ORDER BY occurred_at, action"
                ),
                {"s": employee.keycloak_user_id},
            )
        ]


# ------------------------------------------------------------------ success


def test_a_ready_employee_is_activated_from_authoritative_data_only(
    api, keycloak, world, superuser_engine
) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme)

    response = activate(api, employee, acme)

    assert response.status_code == 200 and response.json() == {"status": "active"}
    after = state(superuser_engine, employee)
    assert after["status"] == "active" and after["invitation"] == "completed"
    assert after["activated_at"] == after["completed_at"]  # both the database clock of ONE transaction
    assert after["passkeys"] == [("cred-1", "Work laptop")]  # the baseline, exactly as Keycloak reported it
    assert set(audit(superuser_engine, employee)) == {
        ("employee.activated", "success", None),
        ("invitation.completed", "success", None),
    }
    # Keycloak was only READ, and only about this one person.
    assert keycloak.operations() == ["get_user", "passkey_inventory"]
    assert keycloak.touched_ids() == {employee.keycloak_user_id}


def test_a_repeated_call_changes_nothing(api, keycloak, world, superuser_engine) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme)
    assert activate(api, employee, acme).status_code == 200
    first, events = state(superuser_engine, employee), audit(superuser_engine, employee)

    again = activate(api, employee, acme)

    assert again.status_code == 200 and again.json() == {"status": "active"}
    assert state(superuser_engine, employee) == first and audit(superuser_engine, employee) == events


def test_activation_grants_no_permission_roles_still_come_from_the_database(
    api, keycloak, world, superuser_engine
) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme)
    assert activate(api, employee, acme).status_code == 200

    me = api.client.get("/api/v1/me", headers=bearer(employee.keycloak_user_id, acme))
    roles_route = api.client.get(
        f"/api/v1/employees/{employee.id}/roles", headers=bearer(employee.keycloak_user_id, acme)
    )

    assert state(superuser_engine, employee)["roles"] == 0  # activation inserted no role
    assert me.status_code == 200 and me.json()["roles"] == []
    assert "self:activate" not in me.json()["permissions"]  # an ACTIVE employee does not even hold it
    assert set(me.json()["permissions"]) == {
        "self:read",
        "self:manage_passkeys",  # step 3.7: part of the employee baseline (D11, self-service option 1)
        "company:read",
        "department:read",
        "employee:read_directory",
        "privileged:request",  # Phase 6: every active employee may ASK for a temporary role (an admin approves)
    }
    assert roles_route.status_code == 403  # role:read belongs to roles in the DATABASE, not to activation


def test_a_label_longer_than_the_column_is_shortened_and_several_passkeys_are_recorded(
    api, keycloak, world, superuser_engine
) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(
        keycloak, employee, acme, credentials=({"id": "a", "label": "x" * 150}, {"id": "b", "label": None})
    )

    assert activate(api, employee, acme).status_code == 200

    assert state(superuser_engine, employee)["passkeys"] == [("a", "x" * 100), ("b", None)]


# ------------------------------------------------------------------ no redeemed invitation / replay


@pytest.mark.parametrize("invitation", [None, "pending", "completed", "stale_redeemed_then_expired"])
def test_without_a_redeemed_invitation_nothing_happens(
    api, keycloak, world, superuser_engine, invitation
) -> None:
    acme = world.acme
    shape = "stale_redeemed" if invitation == "stale_redeemed_then_expired" else invitation
    employee = person(superuser_engine, acme, invitation=shape)
    if invitation == "stale_redeemed_then_expired":  # an invitation already closed as expired earlier
        with superuser_engine.begin() as conn:
            conn.execute(
                text("UPDATE accesshub.invitations SET status = 'expired' WHERE employee_id = :e"),
                {"e": employee.id},
            )
    in_keycloak(keycloak, employee, acme)
    before = state(superuser_engine, employee)

    response = activate(api, employee, acme)

    assert response.status_code == 409 and response.json() == {"detail": "invitation_not_redeemed"}
    assert state(superuser_engine, employee) == before  # still invited, invitation untouched
    assert keycloak.calls == []  # refused before asking Keycloak
    assert audit(superuser_engine, employee)[-1] == (
        "employee.activation_refused",
        "denied",
        "no_redeemed_invitation",
    )


def test_a_used_invitation_cannot_activate_twice_after_the_person_was_reset(
    api, keycloak, world, superuser_engine
) -> None:
    """Replay: activation completed the invitation; if the person is later back to 'invited' (an IT reset in
    3.7), that OLD, completed invitation is worth nothing - only a new redeemed one is."""
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme)
    assert activate(api, employee, acme).status_code == 200
    with superuser_engine.begin() as conn:  # what an IT reset will do: back to invited
        conn.execute(
            text("UPDATE accesshub.employees SET status = 'invited' WHERE id = :e"), {"e": employee.id}
        )

    replay = activate(api, employee, acme)

    assert replay.status_code == 409 and replay.json() == {"detail": "invitation_not_redeemed"}
    assert state(superuser_engine, employee)["status"] == "invited"


# ------------------------------------------------------------------ expiry


def test_a_redemption_older_than_30_minutes_expires_the_invitation(
    api, keycloak, world, superuser_engine
) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme, invitation="stale_redeemed")  # redeemed 45 minutes ago
    in_keycloak(keycloak, employee, acme)

    response = activate(api, employee, acme)

    assert response.status_code == 409 and response.json() == {"detail": "activation_window_expired"}
    after = state(superuser_engine, employee)
    assert after["status"] == "invited" and after["invitation"] == "expired"  # closed: HR must resend
    assert keycloak.calls == []
    events = audit(superuser_engine, employee)
    assert ("invitation.expired", "denied", "activation_window") in events
    assert ("employee.activation_refused", "denied", "activation_window_expired") in events


# ------------------------------------------------------------------ fresh login (auth_time, never iat)


def _redeemed_epoch(superuser_engine, employee) -> float:
    return state(superuser_engine, employee)["redeemed_at"].timestamp()


def test_an_old_token_cannot_activate(api, keycloak, world, superuser_engine) -> None:
    """A genuine, unexpired token whose LOGIN happened before the invitation was redeemed (e.g. left over
    from before an IT reset) is refused, even though the token itself was minted just now (iat)."""
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme)
    authenticated = int(_redeemed_epoch(superuser_engine, employee) - 61)

    response = activate(api, employee, acme, auth_time=authenticated, iat=int(time.time()))

    assert response.status_code == 409 and response.json() == {"detail": "sign_in_again"}
    assert state(superuser_engine, employee)["status"] == "invited"
    assert state(superuser_engine, employee)["invitation"] == "redeemed"  # still usable after a fresh sign-in
    assert keycloak.calls == []
    assert audit(superuser_engine, employee)[-1][2] == "authenticated_before_redemption"


def test_a_login_within_the_60_second_clock_tolerance_is_accepted(
    api, keycloak, world, superuser_engine
) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme)
    within = int(_redeemed_epoch(superuser_engine, employee)) - 59  # rounded down: at most 60 s before

    assert activate(api, employee, acme, auth_time=within).status_code == 200


def test_a_token_without_auth_time_cannot_activate(api, keycloak, world, superuser_engine) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme)

    response = activate(api, employee, acme, auth_time=REMOVE)  # iat is present - and NOT used instead

    assert response.status_code == 409 and response.json() == {"detail": "sign_in_again"}
    assert audit(superuser_engine, employee)[-1][2] == "auth_time_missing"


# ------------------------------------------------------------------ the live Keycloak check


def test_no_passkey_yet_is_refused_and_a_retry_works_once_there_is_one(
    api, keycloak, world, superuser_engine
) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme, credentials=())

    missing = activate(api, employee, acme)

    assert missing.status_code == 409 and missing.json() == {"detail": "passkey_missing"}
    assert state(superuser_engine, employee)["invitation"] == "redeemed"  # kept: try again within the window
    keycloak.users[employee.keycloak_user_id]["credentials"] = [PASSKEY]  # the person finishes registering
    assert activate(api, employee, acme).status_code == 200


def test_the_api_asks_keycloak_itself_and_ignores_what_the_client_claims(
    api, keycloak, world, superuser_engine
) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme, credentials=())

    claimed = activate(api, employee, acme, body={"passkey": "cred-1", "has_passkey": True})

    assert claimed.status_code == 422  # no body is accepted at all
    assert activate(api, employee, acme, body={}).json() == {"detail": "passkey_missing"}  # Keycloak decides
    assert "passkey_inventory" in keycloak.operations()


@pytest.mark.parametrize(
    ("problem", "setup"),
    [
        ("unexpected_credentials", {"credentials": ("password", PASSKEY)}),
        ("keycloak_email_mismatch", {"email": "someone.else@example.test"}),
        ("keycloak_user_disabled", {"enabled": False}),
        ("keycloak_user_missing", None),
    ],
)
def test_an_inconsistent_keycloak_account_is_refused_and_the_invitation_revoked(
    api, keycloak, world, superuser_engine, problem, setup
) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    if setup is not None:
        in_keycloak(keycloak, employee, acme, **setup)

    response = activate(api, employee, acme)

    assert response.status_code == 409 and response.json() == {"detail": "account_needs_review"}
    after = state(superuser_engine, employee)
    assert after["status"] == "invited" and after["invitation"] == "revoked" and after["passkeys"] == []
    assert audit(superuser_engine, employee)[-1] == ("employee.activation_refused", "denied", problem)


@pytest.mark.parametrize("failing", ["get_user", "passkey_inventory"])
def test_a_keycloak_outage_changes_nothing(api, keycloak, world, superuser_engine, failing) -> None:
    acme = world.acme
    employee = person(superuser_engine, acme)
    in_keycloak(keycloak, employee, acme)
    keycloak.fail_on.add(failing)
    before = state(superuser_engine, employee)

    response = activate(api, employee, acme)

    assert response.status_code == 503 and response.json() == {"detail": "Please try again in a few minutes."}
    assert state(superuser_engine, employee) == before
    assert audit(superuser_engine, employee)[-1] == (
        "employee.activation_failed",
        "failure",
        "keycloak_error",
    )


# ------------------------------------------------------------------ wrong user, wrong tenant, invalid states


def test_you_can_only_ever_activate_yourself(api, keycloak, world, superuser_engine) -> None:
    acme = world.acme
    caller, ready_colleague = person(superuser_engine, acme, invitation=None), person(superuser_engine, acme)
    in_keycloak(keycloak, caller, acme)
    in_keycloak(keycloak, ready_colleague, acme)
    colleague_before = state(superuser_engine, ready_colleague)

    named = activate(api, caller, acme, body={"employee_id": str(ready_colleague.id)})
    own = activate(api, caller, acme)

    assert named.status_code == 422  # nobody can be named
    assert own.status_code == 409 and own.json() == {
        "detail": "invitation_not_redeemed"
    }  # the CALLER's state
    assert state(superuser_engine, ready_colleague) == colleague_before
    assert ready_colleague.keycloak_user_id not in keycloak.touched_ids()


def test_another_companys_people_are_never_touched(api, keycloak, world, superuser_engine) -> None:
    acme, beta = world.acme, world.beta
    beta_person = person(superuser_engine, beta)
    in_keycloak(keycloak, beta_person, beta)
    before = state(superuser_engine, beta_person)

    with_acme_claim = activate(api, beta_person, acme)  # Beta's person presenting Acme's organization claim
    acme_person = person(superuser_engine, acme)
    in_keycloak(keycloak, acme_person, acme)
    assert activate(api, acme_person, acme).status_code == 200  # Acme activations go on ...

    assert with_acme_claim.status_code == 403
    assert state(superuser_engine, beta_person) == before  # ... and Beta's ready person stays untouched


@pytest.mark.parametrize("label", ["suspended", "offboarded"])
def test_suspended_and_offboarded_people_cannot_activate(
    api, keycloak, world, superuser_engine, label
) -> None:
    acme = world.acme
    employee = acme.employees[label]

    response = activate(api, employee, acme)

    assert response.status_code == 403 and response.json() == {"detail": "Access denied"}
    assert keycloak.calls == []


def test_an_invited_employee_is_denied_on_every_other_route(api, world) -> None:
    acme = world.acme
    headers = bearer(acme.employees["invited"].keycloak_user_id, acme)
    tried = 0
    for route in _api_routes():
        for method in route.methods:
            if not route.path.startswith("/api/v1") or (method, route.path) in PUBLIC_API_ROUTES:
                continue
            if route.path == ACTIVATION:
                continue
            path = route.path.replace("{role}", "hr_manager")
            while "{" in path:
                start = path.index("{")
                path = path[:start] + str(uuid.uuid4()) + path[path.index("}") + 1 :]
            response = api.client.request(method, path, headers=headers, json={})
            assert response.status_code == 403, f"{method} {route.path} -> {response.status_code}"
            tried += 1
    assert tried >= 20


# ------------------------------------------------------------------ concurrency


class SlowKeycloak(RecordingKeycloakAdmin):
    """Keeps the first activation inside its transaction long enough for a second one to overlap it."""

    async def passkey_inventory(self, user_id):
        await asyncio.sleep(0.5)
        return await super().passkey_inventory(user_id)


@pytest.mark.anyio
async def test_two_simultaneous_activations_activate_once(test_database, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        company = seed_company(conn, "act")
    employee = person(superuser_engine, company)
    keycloak = SlowKeycloak()
    in_keycloak(keycloak, employee, company)
    app = create_app(test_database.app_settings)
    async with app.router.lifespan_context(app):
        trust_test_tokens(app, test_database.app_settings)
        app.state.keycloak_admin = keycloak
        transport = httpx.ASGITransport(app=app, client=("testclient", 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            first, second = await asyncio.gather(
                *(
                    client.post(ACTIVATION, headers=bearer(employee.keycloak_user_id, company))
                    for _ in range(2)
                )
            )

    assert first.status_code == second.status_code == 200
    events = audit(superuser_engine, employee)
    assert events.count(("employee.activated", "success", None)) == 1  # exactly one activation
    assert keycloak.operations().count("passkey_inventory") == 1  # the second saw "already active"
