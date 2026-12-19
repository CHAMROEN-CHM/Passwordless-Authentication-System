"""Invitation endpoints over HTTP (step 3.2): permissions, tenant isolation, R3, e-mail, audit, and proof
that only SHA-256(token) is stored and the token never leaks.

The public redeem ENDPOINT is step 3.3. Where these tests show that a revoked, reused or expired link
cannot be redeemed, they run the design's single-use statement (§3) in raw SQL as the runtime role.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from sqlalchemy import text

from app import repositories as repo
from app.mail.mailer import SmtpMailer
from tests.support.api import api_client, bearer
from tests.support.database import sync_engine
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer
from tests.support.mailpit import Mailpit
from tests.support.rls import use_context
from tests.support.seed import SeededCompany, seed_company, seed_invitation, token_hash

pytestmark = pytest.mark.integration

INVITATION_FIELDS = {
    "id",
    "employee_id",
    "purpose",
    "status",
    "sent_to_email",
    "created_at",
    "expires_at",
    "redeemed_at",
    "completed_at",
    "closed_at",
}
REDEEM = (
    "UPDATE accesshub.invitations SET status = 'redeemed'"
    " WHERE id = :id AND status = 'pending' AND expires_at > now() RETURNING id"
)


@pytest.fixture(scope="module")
def api(test_database):
    with api_client(
        test_database.app_settings, keycloak_admin=RecordingKeycloakAdmin(), mailer=RecordingMailer()
    ) as (client, app):
        yield SimpleNamespace(client=client, app=app)


@pytest.fixture
def mailer(api) -> RecordingMailer:
    fake = RecordingMailer()
    api.app.state.mailer = fake  # fresh recorder for every test
    return fake


@pytest.fixture
def co(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        return seed_company(conn, "inv")


def as_(company: SeededCompany, person: str) -> dict[str, str]:
    return bearer(company.employees[person].keycloak_user_id, company)


def path(company: SeededCompany, person: str = "invited", invitation_id=None) -> str:
    base = f"/api/v1/employees/{company.employees[person].id}/invitations"
    return f"{base}/{invitation_id}" if invitation_id else base


def stored(superuser_engine, invitation_id) -> dict:
    with superuser_engine.connect() as su:
        row = su.execute(
            text(
                "SELECT status, token_hash, sent_to_email, expires_at - created_at AS lifetime, closed_at"
                " FROM accesshub.invitations WHERE id = :i"
            ),
            {"i": invitation_id},
        ).mappings()
        return dict(row.one())


def audit(superuser_engine, company_id, action: str | None = None) -> list[dict]:
    query = (
        "SELECT action, outcome, reason, target_id, actor_sub, details FROM accesshub.audit_events"
        " WHERE company_id = :c AND (CAST(:a AS text) IS NULL OR action = :a) ORDER BY occurred_at"
    )
    with superuser_engine.connect() as su:
        return [dict(r) for r in su.execute(text(query), {"c": company_id, "a": action}).mappings()]


def redeem_by_token(test_database, token: str) -> list[uuid.UUID]:
    """What the 3.3 endpoint will do, as raw SQL with the runtime role: find by hash only, then burn."""
    engine = sync_engine(test_database.app_settings.database_url())
    try:
        with engine.begin() as conn:
            use_context(conn, invitation_hash=token_hash(token))
            row = conn.execute(text("SELECT id, company_id FROM accesshub.invitations")).one_or_none()
            if row is None:
                return []
            use_context(conn, company=row.company_id)
            return list(conn.execute(text(REDEEM), {"id": row.id}).scalars())
    finally:
        engine.dispose()


# ------------------------------------------------------------------ authorized roles


@pytest.mark.parametrize("person", ["company_admin", "hr_manager"])
def test_authorized_roles_create_list_and_revoke(api, mailer, co, superuser_engine, person) -> None:
    old, headers = co.invitations["invited"], as_(co, person)

    created = api.client.post(path(co), headers=headers)

    assert created.status_code == 201, created.text
    body = created.json()
    assert set(body) == INVITATION_FIELDS
    assert (body["status"], body["purpose"]) == ("pending", "onboarding")
    assert body["sent_to_email"] == co.employees["invited"].email
    # One e-mail, to the address on record, whose token hashes to exactly what the database stores.
    (message,) = mailer.sent
    assert message["To"] == co.employees["invited"].email
    (link,) = mailer.links()
    row = stored(superuser_engine, body["id"])
    assert bytes(row["token_hash"]) == hashlib.sha256(urlsplit(link).fragment.encode()).digest()
    assert row["lifetime"] == timedelta(minutes=30)
    assert stored(superuser_engine, old.id)["status"] == "revoked"  # resend: the older link stops working

    listed = api.client.get(path(co), headers=headers)
    assert listed.status_code == 200
    assert [(i["id"], i["status"]) for i in listed.json()] == [
        (body["id"], "pending"),
        (str(old.id), "revoked"),
    ]

    revoked = api.client.delete(path(co, invitation_id=body["id"]), headers=headers)
    again = api.client.delete(path(co, invitation_id=body["id"]), headers=headers)
    assert revoked.status_code == again.status_code == 200
    assert revoked.json()["status"] == "revoked" and revoked.json()["closed_at"] is not None
    assert again.json() == revoked.json()  # repeating is harmless ...

    events = [e for e in audit(superuser_engine, co.id) if e["action"].startswith("invitation.")]
    assert sorted(e["action"] for e in events) == [  # ... and wrote nothing the second time
        "invitation.created",
        "invitation.revoked",  # replaced by the new one
        "invitation.revoked",  # revoked by the user
        "invitation.sent",
    ]
    assert {e["actor_sub"] for e in events} == {co.employees[person].keycloak_user_id}
    assert {e["outcome"] for e in events} == {"success"}
    reasons = sorted(e["details"]["reason"] for e in events if e["action"] == "invitation.revoked")
    assert reasons == ["replaced", "revoked_by_user"]


def test_an_empty_body_is_fine(api, mailer, co) -> None:
    assert api.client.post(path(co), json={}, headers=as_(co, "hr_manager")).status_code == 201
    assert len(mailer.sent) == 1


@pytest.mark.parametrize(
    "body",
    [{"email": "attacker@evil.test"}, {"sent_to_email": "x@evil.test"}, {"company_id": str(uuid.uuid4())}],
)
def test_the_request_cannot_choose_where_the_link_goes(api, mailer, co, body) -> None:
    response = api.client.post(path(co), json=body, headers=as_(co, "hr_manager"))

    assert response.status_code == 422
    assert mailer.sent == []


# ------------------------------------------------------------------ unauthorized roles


@pytest.mark.parametrize("person", ["it_admin", "employee"])
def test_roles_without_employee_invite_are_denied_and_nothing_happens(
    api, mailer, co, superuser_engine, person
) -> None:
    headers = as_(co, person)

    statuses = [
        api.client.post(path(co), headers=headers).status_code,
        api.client.get(path(co), headers=headers).status_code,
        api.client.delete(path(co, invitation_id=co.invitations["invited"].id), headers=headers).status_code,
    ]

    assert statuses == [403, 403, 403]
    assert mailer.sent == []
    assert stored(superuser_engine, co.invitations["invited"].id)["status"] == "pending"
    denied = audit(superuser_engine, co.id, "authz.denied")
    assert [d["reason"] for d in denied] == ["missing_permission:employee:invite"] * 3


def test_platform_admin_cannot_use_invitation_routes(api, mailer, co, tenants, superuser_engine) -> None:
    headers = bearer(tenants.platform_admin_sub)

    statuses = [
        api.client.post(path(co), headers=headers).status_code,
        api.client.get(path(co), headers=headers).status_code,
        api.client.delete(path(co, invitation_id=co.invitations["invited"].id), headers=headers).status_code,
    ]

    assert statuses == [403, 403, 403]
    assert mailer.sent == []
    assert stored(superuser_engine, co.invitations["invited"].id)["status"] == "pending"


# ------------------------------------------------------------------ business rules


@pytest.mark.parametrize("person", ["employee", "suspended", "offboarded", "hr_manager"])
def test_only_invited_employees_can_receive_an_onboarding_invitation(api, mailer, co, person) -> None:
    response = api.client.post(path(co, person), headers=as_(co, "hr_manager"))

    assert response.status_code == 409
    assert mailer.sent == []


def test_r3_only_a_company_admin_can_invite_or_revoke_for_a_company_admin(
    api, mailer, co, superuser_engine
) -> None:
    target = co.employees["invited"]
    with superuser_engine.begin() as su:  # like a bootstrapped first admin: invited AND company_admin
        su.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'company_admin', :e)"
            ),
            {"c": co.id, "e": target.id},
        )
    hr = as_(co, "hr_manager")

    as_hr = [
        api.client.post(path(co), headers=hr).status_code,
        api.client.delete(path(co, invitation_id=co.invitations["invited"].id), headers=hr).status_code,
    ]

    assert as_hr == [403, 403] and mailer.sent == []
    assert {d["reason"] for d in audit(superuser_engine, co.id, "authz.denied")} == {
        "rule_r3_company_admin_target"
    }
    assert api.client.post(path(co), headers=as_(co, "company_admin")).status_code == 201
    assert len(mailer.sent) == 1


def test_an_invitation_can_only_be_revoked_through_its_own_employee(
    api, mailer, co, superuser_engine
) -> None:
    someone_elses = co.invitations["employee"].id  # belongs to another employee of the SAME company

    response = api.client.delete(path(co, invitation_id=someone_elses), headers=as_(co, "hr_manager"))

    assert response.status_code == 404
    assert stored(superuser_engine, someone_elses)["status"] == "completed"


def test_finished_invitations_cannot_be_revoked(api, mailer, co) -> None:
    completed = co.invitations["employee"].id

    response = api.client.delete(path(co, "employee", completed), headers=as_(co, "hr_manager"))

    assert response.status_code == 409


def test_an_invitation_past_its_expiry_is_listed_as_expired(api, mailer, co, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        expired = seed_invitation(conn, co, "suspended", status="expired_pending")

    listed = api.client.get(path(co, "suspended"), headers=as_(co, "hr_manager"))

    assert [(i["id"], i["status"]) for i in listed.json()] == [(str(expired.id), "expired")]


def test_list_is_paginated_newest_first(api, mailer, co) -> None:
    hr = as_(co, "hr_manager")
    for _ in range(3):
        assert api.client.post(path(co), headers=hr).status_code == 201

    everything = api.client.get(path(co), headers=hr).json()
    page = api.client.get(path(co), params={"limit": 2, "offset": 1}, headers=hr).json()

    assert len(everything) == 4  # the seed's invitation + 3 new ones
    assert [i["status"] for i in everything] == ["pending", "revoked", "revoked", "revoked"]
    assert page == everything[1:3]
    assert api.client.get(path(co), params={"limit": 201}, headers=hr).status_code == 422


# ------------------------------------------------------------------ failures


def test_failed_email_keeps_the_previous_link_valid_and_stores_nothing_new(
    api, mailer, co, superuser_engine
) -> None:
    mailer.fail = True

    response = api.client.post(path(co), headers=as_(co, "hr_manager"))

    assert response.status_code == 503
    assert response.json()["detail"] == "E-mail service unavailable, please try again"
    with superuser_engine.connect() as su:
        rows = su.execute(
            text("SELECT id, status FROM accesshub.invitations WHERE employee_id = :e"),
            {"e": co.employees["invited"].id},
        ).all()
    assert [(r.id, r.status) for r in rows] == [(co.invitations["invited"].id, "pending")]
    failures = audit(superuser_engine, co.id, "invitation.sent")
    assert [(f["outcome"], f["reason"]) for f in failures] == [("failure", "mail_unavailable")]
    assert audit(superuser_engine, co.id, "invitation.created") == []
    assert audit(superuser_engine, co.id, "invitation.revoked") == []


def test_losing_a_race_sends_nothing_and_changes_nothing(
    api, mailer, co, superuser_engine, monkeypatch
) -> None:
    async def lost_race(*args, **kwargs):  # another request created an invitation in the meantime
        return []

    monkeypatch.setattr(repo, "close_open_invitations", lost_race)

    response = api.client.post(path(co), headers=as_(co, "hr_manager"))

    assert response.status_code == 409  # the unique index refused the second open invitation
    assert mailer.sent == []
    assert stored(superuser_engine, co.invitations["invited"].id)["status"] == "pending"


# ------------------------------------------------------------------ cross-tenant


def test_company_a_cannot_create_list_or_revoke_company_b_invitations(api, mailer, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        acme, beta = seed_company(conn, "inva"), seed_company(conn, "invb")
    beta_invitation = beta.invitations["invited"].id

    for person in ("company_admin", "hr_manager"):
        headers = as_(acme, person)
        statuses = [
            api.client.post(path(beta), headers=headers).status_code,
            api.client.get(path(beta), headers=headers).status_code,
            api.client.delete(path(beta, invitation_id=beta_invitation), headers=headers).status_code,
            # Acme's own employee id combined with Beta's invitation id: still not found.
            api.client.delete(path(acme, invitation_id=beta_invitation), headers=headers).status_code,
        ]
        assert statuses == [404, 404, 404, 404], person

    assert mailer.sent == []
    assert stored(superuser_engine, beta_invitation)["status"] == "pending"
    assert audit(superuser_engine, beta.id, "invitation.created") == []


# ------------------------------------------------------------------ the token never leaks (real Mailpit)


def test_end_to_end_through_mailpit_only_the_hash_is_stored_and_the_token_never_leaks(
    api, co, superuser_engine, test_database, caplog
) -> None:
    api.app.state.mailer = SmtpMailer(host="127.0.0.1", port=1025, timeout_seconds=10)
    mailpit = Mailpit()
    mailpit.watch(co.employees["invited"].email)  # cleaned up even if an assertion fails midway
    hr = as_(co, "hr_manager")
    try:
        with caplog.at_level(logging.DEBUG):
            created = api.client.post(path(co), headers=hr)
            listed = api.client.get(path(co), headers=hr)
        assert created.status_code == 201, created.text
        (message,) = mailpit.messages_to(co.employees["invited"].email)
        link = next(word for word in message["Text"].split() if "/invite#" in word)
        token = urlsplit(link).fragment
        digest = hashlib.sha256(token.encode()).digest()

        # 1. The database holds the digest, never the token: not in the invitation, not in the audit log.
        with superuser_engine.connect() as su:
            row = su.execute(
                text("SELECT token_hash, t::text AS raw FROM accesshub.invitations t WHERE id = :i"),
                {"i": created.json()["id"]},
            ).one()
            audit_text = su.execute(
                text(
                    "SELECT coalesce(string_agg(t::text, ' '), '') FROM accesshub.audit_events t WHERE company_id = :c"
                ),
                {"c": co.id},
            ).scalar_one()
        assert bytes(row.token_hash) == digest
        assert token not in row.raw
        assert token not in audit_text and digest.hex() not in audit_text
        # 2. Not in any API response, not in any log record.
        for response in (created, listed):
            assert token not in response.text and digest.hex() not in response.text
            assert "token" not in response.text
        assert all(token not in record.getMessage() for record in caplog.records)

        # 3. A revoked link can never be redeemed.
        assert api.client.delete(path(co, invitation_id=created.json()["id"]), headers=hr).status_code == 200
        assert redeem_by_token(test_database, token) == []

        # 4. A fresh link works exactly ONCE.
        fresh = api.client.post(path(co), headers=hr)
        messages = mailpit.messages_to(co.employees["invited"].email, expected=2)
        fresh_token = next(
            urlsplit(w).fragment
            for m in messages
            for w in m["Text"].split()
            if "/invite#" in w and token not in w
        )
        assert redeem_by_token(test_database, fresh_token) == [uuid.UUID(fresh.json()["id"])]
        assert redeem_by_token(test_database, fresh_token) == []
    finally:
        mailpit.cleanup()


def test_an_expired_link_can_never_be_redeemed(co, superuser_engine, test_database) -> None:
    with superuser_engine.begin() as conn:
        expired = seed_invitation(conn, co, "suspended", status="expired_pending")

    assert redeem_by_token(test_database, expired.token) == []
    assert stored(superuser_engine, expired.id)["status"] == "pending"  # untouched; reported as expired
