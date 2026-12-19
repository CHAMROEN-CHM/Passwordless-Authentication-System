"""PUBLIC invitation redemption + Keycloak hand-over (step 3.3), with a recording fake Keycloak.

The app runs behind a configured trusted proxy (10.250.0.1) so every test can use its own client address
(X-Forwarded-For) and therefore its own rate-limit bucket. Spoofing and rate limiting themselves are in
test_api_redeem_rate_limit.py; the live Keycloak hand-over is in test_redeem_live_keycloak.py.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import text

from app.keycloak.admin import PASSKEY_SETUP_ACTION, KeycloakUnavailable
from app.main import create_app
from app.services import redemption
from tests.support.api import api_client, trust_test_tokens
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer
from tests.support.seed import SeededCompany, seed_company, seed_invitation

pytestmark = pytest.mark.integration

PROXY = "10.250.0.1"
REDEEM = "/api/v1/invitations/redeem"
GONE = {"detail": "This invitation link is no longer valid."}
CALLBACK = "http://localhost:5173/auth/callback"


@pytest.fixture(scope="module")
def api(test_database):
    settings = test_database.app_settings.model_copy(update={"trusted_proxies": ["10.250.0.0/24"]})
    with api_client(
        settings, keycloak_admin=RecordingKeycloakAdmin(), mailer=RecordingMailer(), client_address=PROXY
    ) as (client, app):
        yield SimpleNamespace(client=client, app=app, settings=settings)


@pytest.fixture
def keycloak(api) -> RecordingKeycloakAdmin:
    api.app.state.keycloak_admin = fake = RecordingKeycloakAdmin()
    return fake


@pytest.fixture
def co(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        return seed_company(conn, "rdm")


def known_user(
    keycloak: RecordingKeycloakAdmin, company: SeededCompany, person: str = "invited"
) -> uuid.UUID:
    """Make the fake Keycloak know the employee's identity exactly as Phase 2 created it."""
    employee = company.employees[person]
    keycloak.add_existing_user(employee.keycloak_user_id, employee.email, company.keycloak_org_id)
    return employee.keycloak_user_id


def redeem(api, token: str | None, *, ip: str | None = None, **kwargs) -> httpx.Response:
    headers = {"X-Forwarded-For": ip or f"198.18.{secrets.randbelow(256)}.{secrets.randbelow(256)}"}
    body = {"token": token} if token is not None else kwargs.pop("json")
    return api.client.post(REDEEM, json=body, headers=headers, **kwargs)


def invitation_status(superuser_engine, invitation_id) -> str:
    with superuser_engine.connect() as su:
        query = text("SELECT status FROM accesshub.invitations WHERE id = :i")
        return su.execute(query, {"i": invitation_id}).scalar_one()


def audit_for(superuser_engine, response: httpx.Response) -> list[dict]:
    with superuser_engine.connect() as su:
        rows = su.execute(
            text(
                "SELECT action, outcome, reason, company_id, target_id, details, details::text AS raw"
                " FROM accesshub.audit_events WHERE request_id = :r ORDER BY occurred_at, action"
            ),
            {"r": response.headers["x-request-id"]},
        ).mappings()
        return [dict(r) for r in rows]


# ------------------------------------------------------------------ success


def test_valid_invitation_hands_over_to_keycloak_and_nothing_else(
    api, keycloak, co, superuser_engine, caplog
) -> None:
    user_id = known_user(keycloak, co)
    unrelated = known_user(keycloak, co, "employee")  # another identity Keycloak knows
    invitation = co.invitations["invited"]

    with caplog.at_level(logging.DEBUG):
        response = redeem(api, invitation.token)

    assert response.status_code == 200, response.text
    assert response.json() == {"next_step": "check_email"}
    assert invitation_status(superuser_engine, invitation.id) == "redeemed"
    # Keycloak: exactly this user enabled, e-mail verified, passkey registration required, ONE 10-minute link.
    user = keycloak.users[user_id]
    assert (user["enabled"], user["emailVerified"], user["requiredActions"]) == (
        True,
        True,
        [PASSKEY_SETUP_ACTION],
    )
    assert keycloak.setup_emails == [
        {"user_id": user_id, "client_id": "accesshub-portal", "redirect_uri": CALLBACK, "lifespan": 600}
    ]
    assert keycloak.touched_ids() == {user_id, co.keycloak_org_id}
    assert keycloak.users[unrelated]["enabled"] is False  # never touched
    # Not activated: that needs a passkey login (step 3.5).
    with superuser_engine.connect() as su:
        employee = su.execute(
            text("SELECT status, activated_at FROM accesshub.employees WHERE id = :e"),
            {"e": co.employees["invited"].id},
        ).one()
    assert (employee.status, employee.activated_at) == ("invited", None)
    # Audited in the company's own trail; the token appears nowhere.
    events = audit_for(superuser_engine, response)
    # (audit times are transaction start times, so compare the set rather than the order)
    assert sorted(e["action"] for e in events) == [
        "invitation.keycloak_handover_started",
        "invitation.keycloak_handover_succeeded",
        "invitation.redeemed",
    ]
    assert {e["company_id"] for e in events} == {co.id} and {e["outcome"] for e in events} == {"success"}
    assert all(
        invitation.token not in e["raw"] and invitation.token_hash.hex() not in e["raw"] for e in events
    )
    assert invitation.token not in response.text
    assert all(invitation.token not in r.getMessage() for r in caplog.records)


def test_an_existing_passkey_means_sign_in_without_another_email(api, keycloak, co, superuser_engine) -> None:
    user_id = known_user(keycloak, co)
    keycloak.users[user_id]["credentials"] = ["webauthn-passwordless"]  # e.g. activation failed earlier

    response = redeem(api, co.invitations["invited"].token)

    assert response.status_code == 200 and response.json() == {"next_step": "sign_in"}
    assert keycloak.setup_emails == []
    assert keycloak.users[user_id]["enabled"] is True
    assert keycloak.users[user_id]["requiredActions"] == []  # no forced re-registration
    assert invitation_status(superuser_engine, co.invitations["invited"].id) == "redeemed"


# ------------------------------------------------------------------ the one generic 410


def _bodies_for_every_invalid_state(api, keycloak, co, superuser_engine) -> dict[str, httpx.Response]:
    with superuser_engine.begin() as conn:
        expired = seed_invitation(conn, co, "suspended", status="expired_pending")
    used = co.invitations["invited"]
    known_user(keycloak, co)
    assert redeem(api, used.token).status_code == 200  # now it is used

    with superuser_engine.begin() as conn:  # a second company for the other states
        other = seed_company(conn, "rdm")
        not_invited = seed_invitation(conn, other, "offboarded", status="pending")
        conn.execute(
            text("UPDATE accesshub.invitations SET status = 'revoked' WHERE id = :i"),
            {"i": other.invitations["invited"].id},
        )
    flipped = ("A" if used.token[0] != "A" else "B") + used.token[1:]
    return {
        "unknown": redeem(api, secrets.token_urlsafe(32)),
        "modified": redeem(api, flipped),
        "malformed": redeem(api, "not-a-token"),
        "empty": redeem(api, ""),
        "already used": redeem(api, used.token),
        "expired": redeem(api, expired.token),
        "revoked": redeem(api, other.invitations["invited"].token),
        "completed": redeem(api, other.invitations["employee"].token),
        "employee not invited": redeem(api, not_invited.token),
    }


def test_every_invalid_state_gets_the_identical_generic_410(api, keycloak, co, superuser_engine) -> None:
    responses = _bodies_for_every_invalid_state(api, keycloak, co, superuser_engine)

    for name, response in responses.items():
        assert response.status_code == 410, name
        assert response.json() == GONE, name
    bodies = {r.content for r in responses.values()}
    assert len(bodies) == 1  # byte-identical
    header_names = {frozenset(k for k in r.headers if k != "x-request-id") for r in responses.values()}
    assert len(header_names) == 1


def test_the_reason_is_recorded_internally(api, keycloak, co, superuser_engine) -> None:
    responses = _bodies_for_every_invalid_state(api, keycloak, co, superuser_engine)

    reasons = {
        name: [(e["action"], e["reason"]) for e in audit_for(superuser_engine, r)]
        for name, r in responses.items()
    }
    assert reasons == {
        "unknown": [("invitation.redemption_failed", "unknown_token")],
        "modified": [("invitation.redemption_failed", "unknown_token")],
        "malformed": [("invitation.redemption_failed", "malformed_token")],
        "empty": [("invitation.redemption_failed", "malformed_token")],
        "already used": [("invitation.replay_rejected", "already_redeemed")],
        "expired": [("invitation.expired", "expired")],
        "revoked": [("invitation.replay_rejected", "already_revoked")],
        "completed": [("invitation.replay_rejected", "already_completed")],
        "employee not invited": [("invitation.redemption_failed", "employee_not_invited")],
    }


def test_expired_and_inconsistent_invitations_are_closed(api, keycloak, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        expired = seed_invitation(conn, co, "suspended", status="expired_pending")
        not_invited = seed_invitation(conn, co, "offboarded", status="pending")

    assert redeem(api, expired.token).status_code == 410
    assert redeem(api, not_invited.token).status_code == 410

    assert invitation_status(superuser_engine, expired.id) == "expired"
    assert invitation_status(superuser_engine, not_invited.id) == "revoked"  # fail closed
    assert keycloak.calls == []  # Keycloak never contacted


@pytest.mark.parametrize("change", ["company_suspended", "email_changed"])
def test_a_broken_binding_is_refused_closed_and_keycloak_untouched(
    api, keycloak, co, superuser_engine, change
) -> None:
    known_user(keycloak, co)
    with superuser_engine.begin() as conn:
        if change == "company_suspended":
            conn.execute(
                text("UPDATE accesshub.companies SET status = 'suspended' WHERE id = :c"), {"c": co.id}
            )
        else:  # e-mail is immutable for the API; only a superuser could do this
            conn.execute(
                text("UPDATE accesshub.employees SET email = :e WHERE id = :i"),
                {"e": f"changed.{uuid.uuid4().hex[:6]}@rdm.test", "i": co.employees["invited"].id},
            )

    response = redeem(api, co.invitations["invited"].token)

    assert response.status_code == 410 and response.json() == GONE
    assert invitation_status(superuser_engine, co.invitations["invited"].id) == "revoked"
    assert keycloak.calls == []
    reason = {"company_suspended": "company_not_active", "email_changed": "email_mismatch"}[change]
    assert [e["reason"] for e in audit_for(superuser_engine, response)] == [reason]


# ------------------------------------------------------------------ Keycloak identity checks


@pytest.mark.parametrize(
    "tamper, reason",
    [
        ("missing", "keycloak_user_missing"),
        ("other_email", "keycloak_email_mismatch"),
        ("other_org", "keycloak_user_not_in_company"),
        ("has_password", "unexpected_credentials"),
    ],
)
def test_a_wrong_keycloak_identity_is_never_modified(
    api, keycloak, co, superuser_engine, tamper, reason
) -> None:
    user_id = co.employees["invited"].keycloak_user_id
    if tamper != "missing":
        known_user(keycloak, co)
        user = keycloak.users[user_id]
        if tamper == "other_email":
            user["email"] = "someone.else@evil.test"
        elif tamper == "other_org":
            user["organization"] = uuid.uuid4()
        else:
            user["credentials"] = ["password"]

    response = redeem(api, co.invitations["invited"].token)

    assert response.status_code == 410 and response.json() == GONE
    writes = {"set_user_state", "send_passkey_setup_email", "set_user_enabled"}
    assert not writes & set(keycloak.operations())
    assert invitation_status(superuser_engine, co.invitations["invited"].id) == "revoked"
    failed = [
        e for e in audit_for(superuser_engine, response) if e["action"] == "invitation.redemption_failed"
    ]
    assert [e["reason"] for e in failed] == [reason]


# ------------------------------------------------------------------ failures and compensation


def test_keycloak_lookup_failure_changes_nothing_and_the_link_still_works(
    api, keycloak, co, superuser_engine
) -> None:
    known_user(keycloak, co)
    keycloak.fail_once.add("get_user")

    failed = redeem(api, co.invitations["invited"].token)
    retried = redeem(api, co.invitations["invited"].token)

    assert failed.status_code == 503 and failed.json() == {"detail": "Please try again in a few minutes."}
    assert retried.status_code == 200
    events = audit_for(superuser_engine, failed)
    assert [(e["action"], e["reason"]) for e in events if e["outcome"] == "failure"] == [
        ("invitation.keycloak_handover_failed", "keycloak_error")
    ]
    assert len(keycloak.setup_emails) == 1  # only the successful retry sent one


@pytest.mark.parametrize("failing_step", ["set_user_state", "send_passkey_setup_email", "commit"])
def test_a_failed_hand_over_restores_keycloak_and_keeps_the_invitation_usable(
    api, keycloak, co, superuser_engine, monkeypatch, failing_step
) -> None:
    user_id = known_user(keycloak, co)
    if failing_step == "commit":

        async def broken_commit(session):
            from sqlalchemy.exc import OperationalError

            raise OperationalError("COMMIT", {}, Exception("simulated database failure"))

        monkeypatch.setattr(redemption, "_commit", broken_commit)
    else:
        keycloak.fail_once.add(failing_step)

    response = redeem(api, co.invitations["invited"].token)

    assert response.status_code == 503
    user = keycloak.users[user_id]
    assert (user["enabled"], user["emailVerified"], user["requiredActions"]) == (False, False, [])  # restored
    assert invitation_status(superuser_engine, co.invitations["invited"].id) == "pending"  # not consumed
    failure = next(e for e in audit_for(superuser_engine, response) if e["outcome"] == "failure")
    assert failure["action"] == "invitation.keycloak_handover_failed"
    assert failure["details"]["compensated"] is True
    assert keycloak.touched_ids() <= {user_id, co.keycloak_org_id}

    monkeypatch.undo()
    retry = redeem(api, co.invitations["invited"].token)
    assert retry.status_code == 200  # safe, predictable retry with the same link
    assert keycloak.users[user_id]["enabled"] is True


class RestoreFailsKeycloak(RecordingKeycloakAdmin):
    """Enabling works, the set-up e-mail fails, and putting the old state back fails too."""

    async def set_user_state(self, user_id, *, enabled, email_verified, required_actions) -> None:
        if not enabled:  # the restore call
            self._record("set_user_state", user_id, enabled)
            raise KeycloakUnavailable("simulated outage during the restore")
        await super().set_user_state(
            user_id, enabled=enabled, email_verified=email_verified, required_actions=required_actions
        )


def test_when_compensation_also_fails_it_is_audited_and_the_invitation_stays_pending(
    api, co, superuser_engine
) -> None:
    api.app.state.keycloak_admin = keycloak = RestoreFailsKeycloak()
    user_id = known_user(keycloak, co)
    keycloak.fail_on.add("send_passkey_setup_email")

    response = redeem(api, co.invitations["invited"].token)

    assert response.status_code == 503
    failure = next(e for e in audit_for(superuser_engine, response) if e["outcome"] == "failure")
    assert failure["details"]["compensated"] is False  # a person must check this account
    assert keycloak.users[user_id]["enabled"] is True  # the risk that remains, now visible in the audit log
    assert invitation_status(superuser_engine, co.invitations["invited"].id) == "pending"


# ------------------------------------------------------------------ request handling


@pytest.mark.parametrize("body", [{"token": 5}, {"token": "x", "email": "a@evil.test"}, {}, {"tok": "x"}])
def test_malformed_bodies_get_422_without_echoing_input(api, keycloak, body) -> None:
    response = redeem(api, None, json=body)

    assert response.status_code == 422
    assert "evil" not in response.text and "input" not in response.text


def test_oversized_bodies_are_refused_before_parsing(api, keycloak) -> None:
    response = redeem(api, "A" * 5000)

    assert response.status_code == 413


def test_get_cannot_redeem(api, keycloak, co, superuser_engine) -> None:
    known_user(keycloak, co)
    response = api.client.get(REDEEM, params={"token": co.invitations["invited"].token})

    assert response.status_code == 405  # link scanners use GET; only an explicit POST redeems
    assert invitation_status(superuser_engine, co.invitations["invited"].id) == "pending"


def test_the_token_is_stored_nowhere(api, keycloak, co, superuser_engine) -> None:
    known_user(keycloak, co)
    token = co.invitations["invited"].token
    assert redeem(api, token).status_code == 200

    with superuser_engine.connect() as su:
        for table in ("invitations", "audit_events", "rate_limit_hits", "employees"):
            query = f"SELECT coalesce(string_agg(t::text, ' '), '') FROM accesshub.{table} t"  # noqa: S608
            assert token not in su.execute(text(query)).scalar(), table


# ------------------------------------------------------------------ concurrency


class SlowKeycloak(RecordingKeycloakAdmin):
    """Keeps the first redemption inside its transaction long enough for a second one to overlap it."""

    async def set_user_state(self, user_id, **kwargs) -> None:
        await asyncio.sleep(0.5)
        await super().set_user_state(user_id, **kwargs)


@pytest.mark.anyio
async def test_two_simultaneous_redemptions_give_one_hand_over(test_database, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        company = seed_company(conn, "rdm")
    settings = test_database.app_settings.model_copy(update={"trusted_proxies": ["10.250.0.0/24"]})
    app = create_app(settings)
    keycloak = SlowKeycloak()
    employee = company.employees["invited"]
    keycloak.add_existing_user(employee.keycloak_user_id, employee.email, company.keycloak_org_id)
    token = company.invitations["invited"].token
    async with app.router.lifespan_context(app):
        trust_test_tokens(app, settings)
        app.state.keycloak_admin = keycloak
        transport = httpx.ASGITransport(app=app, client=(PROXY, 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            first, second = await asyncio.gather(
                *(
                    client.post(REDEEM, json={"token": token}, headers={"X-Forwarded-For": f"198.19.0.{i}"})
                    for i in (1, 2)
                )
            )

    assert sorted([first.status_code, second.status_code]) == [200, 410]
    assert len(keycloak.setup_emails) == 1  # no duplicate set-up e-mail
    assert invitation_status(superuser_engine, company.invitations["invited"].id) == "redeemed"
