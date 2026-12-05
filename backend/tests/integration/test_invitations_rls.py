"""Phase 3.1: the DATABASE ALONE protects invitations and passkey metadata.

Like test_rls.py, every test connects as the real runtime role `accesshub_app` and runs raw SQL - no
FastAPI code is involved - against the dedicated `accesshub_test` database (docs/phase-3-design.md §3-§4).
"""

from __future__ import annotations

import secrets
import threading
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import DataError, IntegrityError, ProgrammingError

from tests.support.database import TestDatabase, sync_engine
from tests.support.rls import PERMISSION_DENIED, RLS_VIOLATION, attempt, count, use_context
from tests.support.seed import (
    SeededCompany,
    SeededInvitation,
    seed_company,
    seed_invitation,
    seed_platform_admin,
    token_hash,
)

pytestmark = pytest.mark.integration

# The exact single-use statement from the design (§3): the database lets only ONE caller win.
REDEEM = (
    "UPDATE accesshub.invitations SET status = 'redeemed'"
    " WHERE id = :id AND status = 'pending' AND expires_at > now() RETURNING id"
)
# How the API will create an invitation: no status, no timestamps (the database supplies them).
INSERT_INVITATION = (
    "INSERT INTO accesshub.invitations (company_id, employee_id, token_hash, sent_to_email, purpose,"
    " created_by_sub, expires_at) VALUES (:c, :e, :h, :email, 'onboarding', :by,"
    " now() + make_interval(mins => :m)) RETURNING id"
)
SET_STATUS = "UPDATE accesshub.invitations SET status = :s WHERE id = :i"
NOT_ALLOWED = "is not allowed"


@dataclass
class World:
    acme: SeededCompany
    beta: SeededCompany
    platform_admin_sub: uuid.UUID
    expired: SeededInvitation  # Acme: still 'pending' but past expires_at
    stale: SeededInvitation  # Acme: redeemed more than 30 minutes ago, never activated


@pytest.fixture(scope="module")
def superuser(test_database: TestDatabase) -> Iterator[Engine]:
    engine = sync_engine(test_database.superuser_url)
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def world(superuser: Engine) -> World:
    with superuser.begin() as conn:
        acme, beta = seed_company(conn, "acme"), seed_company(conn, "beta")
        expired = seed_invitation(conn, acme, "suspended", status="expired_pending")
        stale = seed_invitation(conn, acme, "offboarded", status="stale_redeemed")
        return World(acme, beta, seed_platform_admin(conn), expired, stale)


@pytest.fixture(scope="module")
def app_engine(test_database: TestDatabase) -> Iterator[Engine]:
    engine = sync_engine(test_database.app_settings.database_url())
    yield engine
    engine.dispose()


@pytest.fixture
def conn(app_engine: Engine) -> Iterator[Connection]:
    with app_engine.connect() as connection:  # one transaction; rolled back at the end
        yield connection


def ids(conn: Connection, sql: str, params: dict | None = None) -> list[uuid.UUID]:
    return list(conn.execute(text(sql), params or {}).scalars())


def invitation_params(company: SeededCompany, person: str, *, minutes: int = 30) -> dict:
    employee = company.employees[person]
    return {
        "c": company.id,
        "e": employee.id,
        "h": token_hash(secrets.token_urlsafe(32)),
        "email": employee.email,
        "by": company.employees["hr_manager"].keycloak_user_id,
        "m": minutes,
    }


def new_invitation(conn: Connection, company: SeededCompany, person: str) -> uuid.UUID:
    return conn.execute(text(INSERT_INVITATION), invitation_params(company, person)).scalar_one()


def move(conn: Connection, invitation_id: uuid.UUID, status: str) -> None:
    assert conn.execute(text(SET_STATUS), {"s": status, "i": invitation_id}).rowcount == 1


def clock(conn: Connection, invitation_id: uuid.UUID) -> tuple:
    """(status, redeemed_at = now(), completed_at = now(), closed_at = now()) - None where not set."""
    return tuple(
        conn.execute(
            text(
                "SELECT status, redeemed_at = now(), completed_at = now(), closed_at = now()"
                " FROM accesshub.invitations WHERE id = :i"
            ),
            {"i": invitation_id},
        ).one()
    )


# ------------------------------------------------------------------ the public redeem lookup (hash only)


def test_hash_lookup_reveals_exactly_the_one_matching_invitation(conn, world) -> None:
    invitation = world.acme.invitations["invited"]
    use_context(conn, invitation_hash=invitation.token_hash)  # no company, no user: the public endpoint

    assert ids(conn, "SELECT id FROM accesshub.invitations") == [invitation.id]
    for table in (
        "companies",
        "employees",
        "departments",
        "employee_roles",
        "known_passkeys",
        "audit_events",
    ):
        assert count(conn, f"SELECT count(*) FROM accesshub.{table}") == 0, table  # noqa: S608


def test_wrong_or_modified_tokens_reveal_nothing(conn, world) -> None:
    token = world.acme.invitations["invited"].token
    one_character_changed = ("A" if token[0] != "A" else "B") + token[1:]

    for candidate in (token_hash(one_character_changed), token_hash(secrets.token_urlsafe(32))):
        use_context(conn, invitation_hash=candidate)
        assert count(conn, "SELECT count(*) FROM accesshub.invitations") == 0


def test_hash_lookup_is_read_only(conn, world) -> None:
    invitation = world.acme.invitations["invited"]
    use_context(conn, invitation_hash=invitation.token_hash)

    # The redeemer can SEE the row, but cannot burn, change or add anything until the API sets the
    # company context from that row.
    assert attempt(conn, REDEEM, {"id": invitation.id}) == 0
    assert attempt(conn, SET_STATUS, {"s": "revoked", "i": invitation.id}) == 0
    forged = attempt(conn, INSERT_INVITATION, invitation_params(world.acme, "hr_manager"))
    assert isinstance(forged, ProgrammingError) and RLS_VIOLATION in str(forged)


def test_hash_lookup_never_grants_write_access_across_companies(conn, world) -> None:
    beta, beta_invitation = world.beta, world.beta.invitations["invited"]
    use_context(conn, company=world.acme.id, invitation_hash=beta_invitation.token_hash)

    # Holding Beta's token lets you read that ONE invitation (that is how redemption starts) ...
    in_beta = "SELECT count(*) FROM accesshub.{} WHERE company_id = :b"
    assert count(conn, in_beta.format("invitations"), {"b": beta.id}) == 1
    # ... but not change it from Acme's context, and nothing else of Beta becomes visible.
    assert attempt(conn, REDEEM, {"id": beta_invitation.id}) == 0
    for table in ("employees", "known_passkeys", "audit_events"):
        assert count(conn, in_beta.format(table), {"b": beta.id}) == 0, table


def test_malformed_invitation_hash_fails_closed(conn) -> None:
    conn.execute(text("SELECT set_config('app.invitation_hash', 'not-hex', true)"))

    outcome = attempt(conn, "SELECT count(*) FROM accesshub.invitations")

    assert isinstance(outcome, DataError)  # an error, never "all rows"


# ------------------------------------------------------------------ tenant isolation


def test_other_companys_invitations_and_passkeys_cannot_be_read_by_exact_id(conn, world) -> None:
    use_context(conn, company=world.acme.id)

    for invitation in world.beta.invitations.values():
        assert (
            count(conn, "SELECT count(*) FROM accesshub.invitations WHERE id = :i", {"i": invitation.id}) == 0
        )
    credential = world.beta.passkeys["employee"]
    assert (
        count(
            conn, "SELECT count(*) FROM accesshub.known_passkeys WHERE credential_id = :k", {"k": credential}
        )
        == 0
    )


def test_cannot_create_invitations_or_passkeys_inside_another_company(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    beta_params = invitation_params(world.beta, "invited")

    invitation = attempt(conn, INSERT_INVITATION, beta_params)
    passkey = attempt(
        conn,
        "INSERT INTO accesshub.known_passkeys (company_id, employee_id, credential_id) VALUES (:c, :e, 'planted')",
        beta_params,
    )

    for name, outcome in (("invitation", invitation), ("passkey", passkey)):
        assert isinstance(outcome, ProgrammingError) and RLS_VIOLATION in str(outcome), name


def test_rows_can_never_be_bound_to_another_companys_employee(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    # Acme's company id (passes RLS) but a Beta employee: the composite foreign key refuses it.
    # (A Beta employee WITHOUT an open invitation, so no other constraint fires first.)
    params = {**invitation_params(world.beta, "hr_manager"), "c": world.acme.id}

    invitation = attempt(conn, INSERT_INVITATION, params)
    passkey = attempt(
        conn,
        "INSERT INTO accesshub.known_passkeys (company_id, employee_id, credential_id) VALUES (:c, :e, 'planted')",
        params,
    )

    assert isinstance(invitation, IntegrityError) and "invitations_employee_same_company_fkey" in str(
        invitation
    )
    assert isinstance(passkey, IntegrityError) and "known_passkeys_employee_same_company_fkey" in str(passkey)


def test_cannot_change_another_companys_invitations_or_passkeys(conn, superuser, world) -> None:
    use_context(conn, company=world.acme.id)
    beta = world.beta
    attacks = [
        ("UPDATE accesshub.invitations SET status = 'revoked' WHERE company_id = :c", {"c": beta.id}),
        (REDEEM, {"id": beta.invitations["invited"].id}),
        ("UPDATE accesshub.known_passkeys SET removed_at = now() WHERE company_id = :c", {"c": beta.id}),
        ("UPDATE accesshub.known_passkeys SET label = 'Pwned' WHERE credential_id = :k", {"k": beta.passkeys["employee"]}),
    ]  # fmt: skip
    for statement, params in attacks:
        assert attempt(conn, statement, params) == 0, statement  # silently matches zero rows

    with superuser.connect() as su:
        statuses = su.execute(
            text("SELECT status FROM accesshub.invitations WHERE company_id = :c ORDER BY status"),
            {"c": beta.id},
        ).scalars()
        assert list(statuses) == ["completed", "pending"]
        passkey = su.execute(
            text("SELECT label, removed_at FROM accesshub.known_passkeys WHERE company_id = :c"),
            {"c": beta.id},
        ).one()
        assert tuple(passkey) == ("Seeded laptop", None)


def test_platform_admins_and_identity_lookups_see_no_invitations_or_passkeys(conn, world) -> None:
    for sub in (
        world.platform_admin_sub,
        world.acme.employees["invited"].keycloak_user_id,  # their own invitation is NOT revealed by sub
        world.acme.employees["employee"].keycloak_user_id,  # nor their own passkeys
    ):
        use_context(conn, sub=sub)
        assert count(conn, "SELECT count(*) FROM accesshub.invitations") == 0
        assert count(conn, "SELECT count(*) FROM accesshub.known_passkeys") == 0


# ------------------------------------------------------------------ column-level grants


def test_api_role_cannot_change_an_invitations_binding_or_timestamps(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    params = {"i": world.acme.invitations["invited"].id}
    changes = {
        "token_hash": "sha256('x'::bytea)",
        "employee_id": "gen_random_uuid()",
        "company_id": "gen_random_uuid()",
        "sent_to_email": "'attacker@evil.test'",  # takeover: send the link somewhere else
        "purpose": "'passkey_reset'",
        "created_by_sub": "gen_random_uuid()",
        "created_at": "now()",
        "expires_at": "now() + interval '1 year'",  # make a link live forever
        "redeemed_at": "NULL",
        "completed_at": "now()",
        "closed_at": "NULL",
    }
    for column, value in changes.items():
        statement = f"UPDATE accesshub.invitations SET {column} = {value} WHERE id = :i"  # noqa: S608
        outcome = attempt(conn, statement, params)
        assert isinstance(outcome, ProgrammingError) and PERMISSION_DENIED in str(outcome), column

    for statement in ("DELETE FROM accesshub.invitations", "TRUNCATE accesshub.invitations"):
        outcome = attempt(conn, statement)
        assert isinstance(outcome, ProgrammingError) and PERMISSION_DENIED in str(outcome), statement


def test_api_role_cannot_choose_status_or_timestamps_when_creating(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    params = invitation_params(world.acme, "hr_manager")
    for column, value in {
        "status": "'redeemed'",
        "created_at": "now() - interval '1 day'",
        "redeemed_at": "now()",
        "completed_at": "now()",
        "closed_at": "now()",
    }.items():
        statement = INSERT_INVITATION.replace("expires_at)", f"expires_at, {column})").replace(
            "=> :m))", f"=> :m), {value})"
        )
        assert statement != INSERT_INVITATION and value in statement  # the replacement really happened
        outcome = attempt(conn, statement, params)
        assert isinstance(outcome, ProgrammingError) and PERMISSION_DENIED in str(outcome), column


def test_api_role_cannot_rewrite_or_delete_passkey_records(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    params = {
        "k": world.acme.passkeys["employee"],
        "c": world.acme.id,
        "e": world.acme.employees["employee"].id,
    }
    statements = [
        "UPDATE accesshub.known_passkeys SET credential_id = 'swapped' WHERE credential_id = :k",
        "UPDATE accesshub.known_passkeys SET employee_id = gen_random_uuid() WHERE credential_id = :k",
        "UPDATE accesshub.known_passkeys SET company_id = gen_random_uuid() WHERE credential_id = :k",
        "UPDATE accesshub.known_passkeys SET first_seen_at = now() WHERE credential_id = :k",
        "INSERT INTO accesshub.known_passkeys (company_id, employee_id, credential_id, first_seen_at)"
        " VALUES (:c, :e, 'backdated', now() - interval '1 year')",
        "INSERT INTO accesshub.known_passkeys (company_id, employee_id, credential_id, removed_at)"
        " VALUES (:c, :e, 'pre-removed', now())",
        "DELETE FROM accesshub.known_passkeys",
        "TRUNCATE accesshub.known_passkeys",
    ]
    for statement in statements:
        outcome = attempt(conn, statement, params)
        assert isinstance(outcome, ProgrammingError) and PERMISSION_DENIED in str(outcome), statement


def test_api_role_can_do_exactly_what_the_flows_need(conn, world) -> None:
    # Positive control: without it, every "denied" test above could pass on a broken setup.
    use_context(conn, company=world.acme.id)
    acme = world.acme

    invitation_id = new_invitation(conn, acme, "hr_manager")
    assert clock(conn, invitation_id) == ("pending", None, None, None)
    assert conn.execute(
        text("SELECT created_at = now() FROM accesshub.invitations WHERE id = :i"), {"i": invitation_id}
    ).scalar_one()  # the database clock, not the caller's

    params = {"c": acme.id, "e": acme.employees["employee"].id}
    conn.execute(
        text(
            "INSERT INTO accesshub.known_passkeys (company_id, employee_id, credential_id, label)"
            " VALUES (:c, :e, 'new-credential', 'Phone')"
        ),
        params,
    )
    changed = attempt(
        conn,
        "UPDATE accesshub.known_passkeys SET label = 'Work phone', removed_at = now()"
        " WHERE credential_id = 'new-credential'",
    )
    assert changed == 1


# ------------------------------------------------------------------ single use and the life cycle

# status -> every status it may NEVER move to
FORBIDDEN = {
    "pending": ["pending", "completed"],  # cannot skip redemption
    "redeemed": ["pending", "redeemed"],  # cannot be re-armed
    "completed": ["pending", "redeemed", "completed", "expired", "revoked"],
    "expired": ["pending", "redeemed", "completed", "expired", "revoked"],
    "revoked": ["pending", "redeemed", "completed", "expired", "revoked"],
}


def test_redemption_is_single_use(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    invitation = world.acme.invitations["invited"]

    first = ids(conn, REDEEM, {"id": invitation.id})
    second = ids(conn, REDEEM, {"id": invitation.id})

    assert first == [invitation.id]
    assert second == []
    assert clock(conn, invitation.id) == ("redeemed", True, None, None)  # redeemed_at from the DB clock


def test_status_can_only_move_forward(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    acme = world.acme

    def refused(invitation_id: uuid.UUID, current: str) -> None:
        for target in FORBIDDEN[current]:
            outcome = attempt(conn, SET_STATUS, {"s": target, "i": invitation_id})
            assert isinstance(outcome, IntegrityError) and NOT_ALLOWED in str(outcome), (
                f"{current} -> {target}"
            )

    completed = new_invitation(conn, acme, "hr_manager")
    refused(completed, "pending")
    move(conn, completed, "redeemed")
    refused(completed, "redeemed")
    move(conn, completed, "completed")
    refused(completed, "completed")

    revoked = new_invitation(conn, acme, "hr_manager")  # allowed: the previous one is closed
    move(conn, revoked, "revoked")
    refused(revoked, "revoked")

    expired = new_invitation(conn, acme, "hr_manager")
    move(conn, expired, "expired")
    refused(expired, "expired")

    abandoned = new_invitation(conn, acme, "hr_manager")
    move(conn, abandoned, "redeemed")
    move(conn, abandoned, "revoked")  # a redeemed but unfinished invitation can still be closed

    # Every outcome timestamp was written by the trigger from the database clock.
    assert clock(conn, completed) == ("completed", True, True, None)
    assert clock(conn, revoked) == ("revoked", None, None, True)
    assert clock(conn, expired) == ("expired", None, None, True)
    assert clock(conn, abandoned) == ("revoked", True, None, True)


def test_expired_invitation_cannot_be_redeemed_even_by_a_careless_query(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    expired_id = world.expired.id

    assert ids(conn, REDEEM, {"id": expired_id}) == []  # the designed statement simply finds nothing
    careless = attempt(conn, SET_STATUS, {"s": "redeemed", "i": expired_id})  # no expiry check at all
    assert isinstance(careless, IntegrityError) and "expired invitation cannot be redeemed" in str(careless)
    assert attempt(conn, SET_STATUS, {"s": "expired", "i": expired_id}) == 1  # it can still be closed


def test_activation_window_closes_30_minutes_after_redemption(conn, world) -> None:
    use_context(conn, company=world.acme.id)

    late = attempt(conn, SET_STATUS, {"s": "completed", "i": world.stale.id})

    assert isinstance(late, IntegrityError) and "activation window" in str(late)
    assert attempt(conn, SET_STATUS, {"s": "expired", "i": world.stale.id}) == 1


def test_invitation_lifetime_is_capped_at_30_minutes(conn, world) -> None:
    use_context(conn, company=world.acme.id)

    for minutes in (31, 60 * 24 * 7, 0, -5):
        outcome = attempt(
            conn, INSERT_INVITATION, invitation_params(world.acme, "hr_manager", minutes=minutes)
        )
        assert isinstance(outcome, IntegrityError), minutes
        assert "invitations_lifetime_at_most_30_minutes" in str(outcome), minutes
    assert attempt(conn, INSERT_INVITATION, invitation_params(world.acme, "hr_manager", minutes=30)) == 1


def test_only_one_open_invitation_per_employee(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    acme, existing = world.acme, world.acme.invitations["invited"]

    def another() -> Exception | int:
        return attempt(conn, INSERT_INVITATION, invitation_params(acme, "invited"))

    while_pending = another()
    ids(conn, REDEEM, {"id": existing.id})
    while_redeemed = another()  # a redeemed (not yet activated) invitation still counts as open
    move(conn, existing.id, "revoked")  # "resend" closes the old one first ...
    after_closing = another()  # ... and only then may a new one exist

    for outcome in (while_pending, while_redeemed):
        assert isinstance(outcome, IntegrityError) and "invitations_one_open_per_employee" in str(outcome)
    assert after_closing == 1


def test_token_hash_must_be_a_unique_sha256_digest(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    params = invitation_params(world.acme, "hr_manager")

    too_short = attempt(conn, INSERT_INVITATION, {**params, "h": secrets.token_bytes(16)})
    duplicate = attempt(
        conn, INSERT_INVITATION, {**params, "h": world.acme.invitations["employee"].token_hash}
    )

    assert isinstance(too_short, IntegrityError) and "invitations_token_hash_check" in str(too_short)
    assert isinstance(duplicate, IntegrityError) and "invitations_token_hash_key" in str(duplicate)


def test_no_role_can_reopen_or_rebind_an_invitation_not_even_the_superuser(superuser, world) -> None:
    acme = world.acme
    with superuser.connect() as su:  # bypasses RLS and grants entirely: only the trigger stands in the way
        for target in ("pending", "redeemed"):
            reopened = attempt(su, SET_STATUS, {"s": target, "i": acme.invitations["employee"].id})
            assert isinstance(reopened, IntegrityError) and NOT_ALLOWED in str(reopened), target
        rebound = attempt(
            su,
            "UPDATE accesshub.invitations SET sent_to_email = 'attacker@evil.test' WHERE id = :i",
            {"i": acme.invitations["invited"].id},
        )
        assert isinstance(rebound, IntegrityError) and "only the status" in str(rebound)


def test_concurrent_redemptions_have_exactly_one_winner(superuser, app_engine) -> None:
    """Two requests present the same token at the same moment: the database lets exactly one win."""
    with superuser.begin() as su:
        race = seed_company(su, "race")  # committed, so two separate connections can see it
    invitation_id = race.invitations["invited"].id
    late: dict[str, object] = {}

    with app_engine.connect() as first, app_engine.connect() as second:
        use_context(first, company=race.id)
        use_context(second, company=race.id)
        second.execute(text("SET LOCAL lock_timeout = '10s'"))  # never hang the test suite
        winner = ids(first, REDEEM, {"id": invitation_id})  # holds the row lock until it commits

        def late_request() -> None:
            try:
                late["rows"] = ids(second, REDEEM, {"id": invitation_id})
                second.commit()
            except Exception as exc:  # reported by the assertion below
                late["error"] = exc

        thread = threading.Thread(target=late_request)
        thread.start()
        _wait_until_a_redemption_waits_for_a_lock(superuser)
        first.commit()
        thread.join(timeout=15)

    assert not thread.is_alive()
    assert winner == [invitation_id]
    assert late == {"rows": []}, late
    with superuser.connect() as su:
        status = su.execute(
            text("SELECT status FROM accesshub.invitations WHERE id = :i"), {"i": invitation_id}
        )
        assert status.scalar_one() == "redeemed"


def _wait_until_a_redemption_waits_for_a_lock(superuser: Engine, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    with superuser.connect() as su:
        while time.monotonic() < deadline:
            waiting = su.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
                    " AND wait_event_type = 'Lock' AND query LIKE '%status = ''redeemed''%'"
                )
            ).scalar_one()
            su.rollback()  # pg_stat_activity is a per-transaction snapshot: start a new one each time
            if waiting:
                return
            time.sleep(0.05)
    pytest.fail("the second redemption never queued behind the first one")


# ------------------------------------------------------------------ the API role cannot weaken security


def test_api_role_cannot_switch_off_invitation_protections(conn) -> None:
    for statement in (
        "ALTER TABLE accesshub.invitations DISABLE TRIGGER invitations_status_rules",
        "ALTER TABLE accesshub.invitations NO FORCE ROW LEVEL SECURITY",
        "ALTER TABLE accesshub.known_passkeys DISABLE ROW LEVEL SECURITY",
        "DROP POLICY invitations_by_hash ON accesshub.invitations",
        "CREATE POLICY open_door ON accesshub.invitations USING (true)",
        "CREATE OR REPLACE FUNCTION accesshub.current_invitation_hash() RETURNS bytea"
        " LANGUAGE sql AS $$ SELECT NULL::bytea $$",
    ):
        outcome = attempt(conn, statement)
        assert isinstance(outcome, ProgrammingError), statement
