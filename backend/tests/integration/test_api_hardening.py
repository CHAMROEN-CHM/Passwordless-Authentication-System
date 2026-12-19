"""Final-review hardening (ADR-0014) through the REAL app against `accesshub_test`.

* H1 / R-M1: every lifecycle change of an employee holds that employee's row lock BEFORE its first Keycloak call,
  so a rename can never write `enabled=true` back over a suspension, and a redemption can never re-enable an
  account that an offboarding just disabled. Proven two ways: (1) another connection holds the lock and the
  request must neither touch Keycloak nor finish until it is released; (2) the race itself, reproduced with the
  recording Keycloak paused between its read and its write-back (as the real client does: GET, then PUT whole).
* R-L1: changes that can remove an active company admin count admins under the COMPANY row lock.
* R-L2: revoking a redeemed invitation disables the Keycloak account first.
* T41: a company suspension disables every non-offboarded identity and ends its sessions; reactivation re-enables
  only `active` employees; partial failures leave fewer rights, never more.
* R-M2 (option B): removing your own passkey ends your OTHER sessions and keeps the requesting one.
* Phase 6 (review F3): a privileged-access decision takes the COMPANY row first, like every change that can take
  the deciding administrator's rights away.

Only the token key, the Keycloak admin client (recording stand-in) and the mailer (recording) are swapped.
"""

from __future__ import annotations

import asyncio
import secrets
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import text

from app.keycloak.admin import KeycloakUnavailable
from app.main import create_app
from tests.support.api import api_client, bearer, trust_test_tokens
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer
from tests.support.seed import SeededCompany, seed_access_request, seed_company, seed_invitation

pytestmark = pytest.mark.integration

PROXY = "10.250.0.1"  # a trusted proxy in these tests: each redemption gets its own rate-limit bucket
REDEEM = "/api/v1/invitations/redeem"
MINE = "/api/v1/me/passkeys"
RESET_BODY = {"reason": "lost_device", "verification_method": "in_person", "ticket_reference": "INC-7"}
HOLD_SECONDS = 0.8  # how long a test holds a row lock while checking that the request waits


# ------------------------------------------------------------------ fixtures and helpers


def _settings(test_database):
    return test_database.app_settings.model_copy(update={"trusted_proxies": ["10.250.0.0/24"]})


@pytest.fixture(scope="module")
def api(test_database):
    with api_client(
        _settings(test_database),
        keycloak_admin=RecordingKeycloakAdmin(),
        mailer=RecordingMailer(),
        client_address=PROXY,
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
def co(superuser_engine) -> SeededCompany:
    with superuser_engine.begin() as conn:
        return seed_company(conn, f"hd{uuid.uuid4().hex[:8]}")


@pytest.fixture
def platform(tenants) -> dict[str, str]:
    return bearer(tenants.platform_admin_sub)


def as_(company: SeededCompany, person: str, **claims) -> dict[str, str]:
    return bearer(company.employees[person].keycloak_user_id, company, **claims)


def xff() -> dict[str, str]:
    return {"X-Forwarded-For": f"198.18.{secrets.randbelow(256)}.{secrets.randbelow(256)}"}


def known_to_keycloak(keycloak: RecordingKeycloakAdmin, company: SeededCompany) -> None:
    """Every seeded employee exists in Keycloak; active ones are enabled and hold one SSO session."""
    for employee in company.employees.values():
        keycloak.add_existing_user(employee.keycloak_user_id, employee.email, company.keycloak_org_id)
        if employee.status == "active":
            keycloak.users[employee.keycloak_user_id].update(enabled=True, emailVerified=True)
            keycloak.add_session(employee.keycloak_user_id)


def kc_user(keycloak, company, person) -> dict:
    return keycloak.users[company.employees[person].keycloak_user_id]


def scalar(superuser_engine, sql: str, **params):
    with superuser_engine.connect() as su:
        return su.execute(text(sql), params).scalar()


def employee_status(superuser_engine, employee_id) -> str:
    return scalar(superuser_engine, "SELECT status FROM accesshub.employees WHERE id = :i", i=employee_id)


def invitation_status(superuser_engine, invitation_id) -> str:
    return scalar(superuser_engine, "SELECT status FROM accesshub.invitations WHERE id = :i", i=invitation_id)


def company_status(superuser_engine, company_id) -> str:
    return scalar(superuser_engine, "SELECT status FROM accesshub.companies WHERE id = :i", i=company_id)


def audit(superuser_engine, company_id, action: str) -> list[dict]:
    with superuser_engine.connect() as su:
        rows = su.execute(
            text(
                "SELECT outcome, reason, target_id, details FROM accesshub.audit_events"
                " WHERE company_id = :c AND action = :a ORDER BY occurred_at, id"
            ),
            {"c": company_id, "a": action},
        ).mappings()
        return [dict(r) for r in rows]


def active_admins(superuser_engine, company_id) -> int:
    return scalar(
        superuser_engine,
        "SELECT count(*) FROM accesshub.employee_roles r JOIN accesshub.employees e"
        " ON e.company_id = r.company_id AND e.id = r.employee_id"
        " WHERE r.company_id = :c AND r.role = 'company_admin' AND e.status = 'active'",
        c=company_id,
    )


def make_admin(superuser_engine, company: SeededCompany, person: str) -> None:
    with superuser_engine.begin() as su:
        su.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'company_admin', :by)"
            ),
            {"c": company.id, "e": company.employees[person].id, "by": uuid.uuid4()},
        )


def redeemed_invitation(superuser_engine, company: SeededCompany) -> uuid.UUID:
    """Replace the invited employee's pending invitation by a REDEEMED one (inside the activation window)."""
    with superuser_engine.begin() as su:
        su.execute(
            text("UPDATE accesshub.invitations SET status = 'revoked' WHERE id = :i"),
            {"i": company.invitations["invited"].id},
        )
        return seed_invitation(su, company, "invited", status="redeemed").id


@contextmanager
def row_locked(superuser_engine, table: str, row_id) -> Iterator[None]:
    """Another connection holds `SELECT ... FOR UPDATE` on one row until the block ends."""
    assert table in {"employees", "companies"}
    with superuser_engine.connect() as conn:
        transaction = conn.begin()
        locked = conn.execute(
            text(f"SELECT id FROM accesshub.{table} WHERE id = :i FOR UPDATE"),  # noqa: S608 - fixed names
            {"i": row_id},
        ).scalar()
        assert locked is not None
        try:
            yield
        finally:
            transaction.rollback()


@asynccontextmanager
async def running(test_database, keycloak, mailer=None):
    settings = _settings(test_database)
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        trust_test_tokens(app, settings)
        app.state.keycloak_admin = keycloak
        app.state.mailer = mailer or RecordingMailer()
        transport = httpx.ASGITransport(app=app, client=(PROXY, 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test", timeout=30) as client:
            yield client


class Gate:
    """Pauses the FIRST call of a Keycloak operation after its read until `open()` (later calls pass)."""

    def __init__(self) -> None:
        self.reached = asyncio.Event()
        self.released = asyncio.Event()
        self.used = False

    async def __call__(self) -> None:
        if self.used:
            return
        self.used = True
        self.reached.set()
        await self.released.wait()

    def open(self) -> None:
        self.released.set()


class Rendezvous:
    """Holds each arriving call until `parties` calls have arrived or `timeout` seconds have passed."""

    def __init__(self, parties: int, timeout: float) -> None:
        self.parties, self.timeout, self.arrived = parties, timeout, 0
        self.all_here = asyncio.Event()

    async def __call__(self) -> None:
        self.arrived += 1
        if self.arrived >= self.parties:
            self.all_here.set()
        try:
            await asyncio.wait_for(self.all_here.wait(), self.timeout)
        except TimeoutError:
            pass


# ------------------------------------------------------------------ H1: every change waits for the row lock

Operation = Callable[[httpx.AsyncClient, SeededCompany, object], Awaitable[httpx.Response]]


async def _rename(client, co, _):
    target = co.employees["employee"]
    return await client.patch(
        f"/api/v1/employees/{target.id}", json={"first_name": "Renamed"}, headers=as_(co, "company_admin")
    )


async def _suspend(client, co, _):
    return await client.post(
        f"/api/v1/employees/{co.employees['employee'].id}/suspend", headers=as_(co, "company_admin")
    )


async def _reactivate(client, co, _):
    target = co.employees["suspended"]
    return await client.post(f"/api/v1/employees/{target.id}/reactivate", headers=as_(co, "company_admin"))


async def _offboard(client, co, _):
    target = co.employees["employee"]
    return await client.post(f"/api/v1/employees/{target.id}/offboard", headers=as_(co, "company_admin"))


async def _grant(client, co, _):
    target = co.employees["employee"]
    return await client.put(
        f"/api/v1/employees/{target.id}/roles/hr_manager", headers=as_(co, "company_admin")
    )


async def _revoke_admin(client, co, _):
    target = co.employees["employee"]  # made a company admin by the test's setup
    return await client.delete(
        f"/api/v1/employees/{target.id}/roles/company_admin", headers=as_(co, "company_admin")
    )


async def _revoke_invitation(client, co, _):
    target, invitation = co.employees["invited"], co.invitations["invited"]
    return await client.delete(
        f"/api/v1/employees/{target.id}/invitations/{invitation.id}", headers=as_(co, "company_admin")
    )


async def _create_invitation(client, co, _):
    target = co.employees["invited"]
    return await client.post(f"/api/v1/employees/{target.id}/invitations", headers=as_(co, "company_admin"))


async def _redeem(client, co, _):
    return await client.post(REDEEM, json={"token": co.invitations["invited"].token}, headers=xff())


async def _it_reset(client, co, _):
    target = co.employees["employee"]
    return await client.post(
        f"/api/v1/employees/{target.id}/passkeys/reset", json=RESET_BODY, headers=as_(co, "it_admin")
    )


async def _suspend_company(client, co, platform):
    return await client.patch(
        f"/api/v1/platform/companies/{co.id}", json={"status": "suspended"}, headers=platform
    )


# name -> (operation, which row the test holds, the person whose row it is (employees), expected status)
LOCKED_OPERATIONS: dict[str, tuple[Operation, str, str | None, int]] = {
    "rename": (_rename, "employees", "employee", 200),
    "suspend: employee row": (_suspend, "employees", "employee", 200),
    "suspend: company row (R4)": (_suspend, "companies", None, 200),
    "reactivate: employee row": (_reactivate, "employees", "suspended", 200),
    "reactivate: company row (T41)": (_reactivate, "companies", None, 200),
    "offboard: employee row": (_offboard, "employees", "employee", 200),
    "offboard: company row (R4)": (_offboard, "companies", None, 200),
    "grant role": (_grant, "employees", "employee", 200),
    "revoke company_admin: company row (R4)": (_revoke_admin, "companies", None, 200),
    "revoke invitation": (_revoke_invitation, "employees", "invited", 200),
    "create invitation": (_create_invitation, "employees", "invited", 201),
    "redeem invitation": (_redeem, "employees", "invited", 200),
    "IT passkey reset: company row (R4)": (_it_reset, "companies", None, 200),
    "company suspension: employee rows (T41)": (_suspend_company, "employees", "invited", 200),
}


@pytest.mark.anyio
@pytest.mark.parametrize("name", list(LOCKED_OPERATIONS))
async def test_a_lifecycle_change_waits_for_the_lock_before_touching_keycloak(
    name, test_database, superuser_engine, tenants
) -> None:
    operation, table, person, expected = LOCKED_OPERATIONS[name]
    with superuser_engine.begin() as conn:
        co = seed_company(conn, f"lk{uuid.uuid4().hex[:8]}")
    if name.startswith("revoke company_admin"):
        make_admin(superuser_engine, co, "employee")
    keycloak = RecordingKeycloakAdmin()
    known_to_keycloak(keycloak, co)
    kc_user(keycloak, co, "employee")["credentials"] = [{"id": str(uuid.uuid4()), "label": "Laptop"}]
    row_id = co.employees[person].id if table == "employees" else co.id
    platform = bearer(tenants.platform_admin_sub)

    async with running(test_database, keycloak, RecordingMailer()) as client:
        with row_locked(superuser_engine, table, row_id):
            task = asyncio.create_task(operation(client, co, platform))
            await asyncio.sleep(HOLD_SECONDS)
            waited = not task.done()
            calls_while_locked = list(keycloak.calls)
        response = await asyncio.wait_for(task, 30)

    assert waited, f"{name}: finished while another transaction held the {table} row lock"
    assert calls_while_locked == [], f"{name}: called Keycloak before taking the lock: {calls_while_locked}"
    assert response.status_code == expected, response.text


# Phase 6 (review F3): decision -> the seeded request's shape it needs.
PAM_DECISIONS = {"approve": "pending", "reject": "pending", "revoke": "running"}


@contextmanager
def company_held_like_lock_company(superuser_engine, company_id) -> Iterator[None]:
    """Another connection holds the company row exactly as `repo.lock_company` does (FOR NO KEY UPDATE). Unlike
    FOR UPDATE, this does NOT block the foreign-key checks of ordinary inserts (audit rows), so a request waits
    here only if it really takes the company lock itself."""
    with superuser_engine.connect() as conn:
        transaction = conn.begin()
        held = conn.execute(
            text("SELECT id FROM accesshub.companies WHERE id = :i FOR NO KEY UPDATE"), {"i": company_id}
        ).scalar()
        assert held is not None
        try:
            yield
        finally:
            transaction.rollback()


@pytest.mark.anyio
@pytest.mark.parametrize("decision", list(PAM_DECISIONS))
async def test_a_privileged_access_decision_waits_for_the_company_lock(
    decision, test_database, co, superuser_engine
) -> None:
    """Approve / reject / revoke take the company row before the requester's and the request's rows - as every
    change that can take a company admin's rights away does (revoking company_admin, suspension, offboarding,
    passkey reset, company suspension). So the trigger's "the decider is an ACTIVE company admin" check reads
    the decider's final state, and a company suspension (which locks every employee row) cannot deadlock with a
    decision that is about to reference the decider's row."""
    with superuser_engine.begin() as conn:
        request_id = seed_access_request(
            conn, co, "employee", shape=PAM_DECISIONS[decision], role="hr_manager"
        )
    path = f"/api/v1/privileged-access-requests/{request_id}/{decision}"

    async with running(test_database, RecordingKeycloakAdmin()) as client:
        with company_held_like_lock_company(superuser_engine, co.id):
            task = asyncio.create_task(client.post(path, headers=as_(co, "company_admin")))
            await asyncio.sleep(HOLD_SECONDS)
            waited = not task.done()
        response = await asyncio.wait_for(task, 30)

    assert waited, f"{decision}: finished while another transaction held the company row"
    assert response.status_code == 200, response.text


# ------------------------------------------------------------------ H1: the races themselves


@pytest.mark.anyio
async def test_a_rename_cannot_write_enabled_back_over_a_suspension(
    test_database, co, superuser_engine
) -> None:
    keycloak = RecordingKeycloakAdmin()
    known_to_keycloak(keycloak, co)
    keycloak.pauses["update_user_names"] = gate = Gate()  # the rename has READ the user (enabled) ...
    target = co.employees["employee"]

    async with running(test_database, keycloak) as client:
        rename = asyncio.create_task(_rename(client, co, None))
        await asyncio.wait_for(gate.reached.wait(), 10)
        suspend = asyncio.create_task(_suspend(client, co, None))
        await asyncio.wait({suspend}, timeout=1.0)  # unlocked code would finish the whole suspension here
        gate.open()  # ... and now writes the whole user back
        renamed, suspended = await asyncio.wait_for(asyncio.gather(rename, suspend), 30)

    assert (renamed.status_code, suspended.status_code) == (200, 200)
    assert employee_status(superuser_engine, target.id) == "suspended"
    assert kc_user(keycloak, co, "employee")["enabled"] is False  # never re-enabled by the stale write-back
    assert kc_user(keycloak, co, "employee")["firstName"] == "Renamed"


@pytest.mark.anyio
async def test_an_offboarding_during_a_redemption_leaves_the_account_disabled(
    test_database, co, superuser_engine
) -> None:
    keycloak = RecordingKeycloakAdmin()
    known_to_keycloak(keycloak, co)
    keycloak.pauses["get_user"] = gate = Gate()  # the redemption is verifying the identity ...
    invited = co.employees["invited"]

    async with running(test_database, keycloak) as client:
        redeem = asyncio.create_task(_redeem(client, co, None))
        await asyncio.wait_for(gate.reached.wait(), 10)
        offboard = asyncio.create_task(
            client.post(f"/api/v1/employees/{invited.id}/offboard", headers=as_(co, "company_admin"))
        )
        await asyncio.wait({offboard}, timeout=1.0)  # unlocked code would offboard completely here
        gate.open()  # ... and would now ENABLE the account
        redeemed, offboarded = await asyncio.wait_for(asyncio.gather(redeem, offboard), 30)

    assert (redeemed.status_code, offboarded.status_code) == (200, 200)  # one after the other
    assert employee_status(superuser_engine, invited.id) == "offboarded"
    assert kc_user(keycloak, co, "invited")["enabled"] is False
    # closed by the offboarding:
    assert invitation_status(superuser_engine, co.invitations["invited"].id) == "revoked"
    assert keycloak.operations().index("set_user_state") < max(
        i for i, op in enumerate(keycloak.operations()) if op == "set_user_enabled"
    )


@pytest.mark.anyio
async def test_two_admins_removing_each_other_at_once_leave_one_active_admin(
    test_database, co, superuser_engine
) -> None:
    make_admin(superuser_engine, co, "hr_manager")
    keycloak = RecordingKeycloakAdmin()
    known_to_keycloak(keycloak, co)
    # Both requests would reach Keycloak (both having counted two admins) if nothing serialised them.
    keycloak.pauses["set_user_enabled"] = Rendezvous(parties=2, timeout=1.0)
    first_admin, second_admin = co.employees["company_admin"], co.employees["hr_manager"]

    async with running(test_database, keycloak) as client:
        a, b = await asyncio.wait_for(
            asyncio.gather(
                client.post(f"/api/v1/employees/{second_admin.id}/suspend", headers=as_(co, "company_admin")),
                client.post(f"/api/v1/employees/{first_admin.id}/suspend", headers=as_(co, "hr_manager")),
            ),
            30,
        )

    assert sorted([a.status_code, b.status_code]) == [200, 409]
    assert active_admins(superuser_engine, co.id) == 1  # R4 held under concurrency


# ------------------------------------------------------------------ races the "waits for the lock" table cannot tell
# (Mutation check: for a role grant, revoking `company_admin`, the redemption's re-read and the company status change,
# the request ALSO waits without the guard - on a foreign-key or DELETE lock - so only the race itself shows the guard.)


async def _until_waiting_on_locks(superuser_engine, count: int) -> None:
    """Until `count` database sessions are blocked on a lock (the app's requests), at most 10 seconds."""
    sql = (
        "SELECT count(*) FROM pg_stat_activity"
        " WHERE wait_event_type = 'Lock' AND datname = current_database() AND pid <> pg_backend_pid()"
    )
    deadline = time.monotonic() + 10
    while scalar(superuser_engine, sql) < count:
        assert time.monotonic() < deadline, f"fewer than {count} requests ever waited on a lock"
        await asyncio.sleep(0.05)


@pytest.mark.anyio
async def test_a_role_granted_while_an_offboarding_is_half_way_is_refused(
    test_database, co, superuser_engine
) -> None:
    """R5 (roles only for active employees) is judged on the status read AFTER the employee lock. Unlocked, the
    grant would read the old `active`, wait only at its insert's foreign-key check, and then give a role to the
    person the offboarding has just removed."""
    keycloak = RecordingKeycloakAdmin()
    known_to_keycloak(keycloak, co)
    # The offboarding holds its locks while it disables the account:
    keycloak.pauses["set_user_enabled"] = gate = Gate()
    target = co.employees["employee"]

    async with running(test_database, keycloak) as client:
        offboard = asyncio.create_task(_offboard(client, co, None))
        await asyncio.wait_for(gate.reached.wait(), 10)
        grant = asyncio.create_task(_grant(client, co, None))
        await _until_waiting_on_locks(superuser_engine, 1)
        gate.open()
        offboarded, granted = await asyncio.wait_for(asyncio.gather(offboard, grant), 30)

    assert offboarded.status_code == 200
    assert granted.status_code == 409, granted.text
    assert employee_status(superuser_engine, target.id) == "offboarded"
    roles = "SELECT count(*) FROM accesshub.employee_roles WHERE employee_id = :e"
    assert scalar(superuser_engine, roles, e=target.id) == 0  # an offboarded person holds no role
    assert audit(superuser_engine, co.id, "role.granted") == []


@pytest.mark.anyio
async def test_two_admins_revoking_each_others_admin_role_at_once_leave_one(
    test_database, co, superuser_engine
) -> None:
    """R-L1 for role revocation, which makes no Keycloak call to pause at: another connection holds both
    `company_admin` ROLE rows, so a request stops at its DELETE - after it has counted the admins. Unserialised,
    both requests would have counted two admins and both would pass; under the company lock the second one waits
    and counts again after the first has committed."""
    make_admin(superuser_engine, co, "hr_manager")
    first_admin, second_admin = co.employees["company_admin"], co.employees["hr_manager"]
    keycloak = RecordingKeycloakAdmin()
    known_to_keycloak(keycloak, co)

    async with running(test_database, keycloak) as client:
        with superuser_engine.connect() as holder:
            transaction = holder.begin()
            holder.execute(
                text(
                    "SELECT 1 FROM accesshub.employee_roles"
                    " WHERE company_id = :c AND role = 'company_admin' FOR UPDATE"
                ),
                {"c": co.id},
            )
            requests = [
                asyncio.create_task(
                    client.delete(
                        f"/api/v1/employees/{second_admin.id}/roles/company_admin",
                        headers=as_(co, "company_admin"),
                    )
                ),
                asyncio.create_task(
                    client.delete(
                        f"/api/v1/employees/{first_admin.id}/roles/company_admin",
                        headers=as_(co, "hr_manager"),
                    )
                ),
            ]
            await _until_waiting_on_locks(superuser_engine, 2)  # both requests are inside, blocked
            transaction.rollback()
        a, b = await asyncio.wait_for(asyncio.gather(*requests), 30)

    assert sorted([a.status_code, b.status_code]) == [200, 409]
    assert active_admins(superuser_engine, co.id) == 1  # R4 held under concurrency


@pytest.mark.anyio
async def test_a_redemption_that_waited_sees_the_invitation_as_it_was_committed(
    test_database, co, superuser_engine
) -> None:
    """The redemption loads the invitation BEFORE it can lock the employee (the employee id comes from the
    invitation), so after the lock it must re-read it. Here the invitation is revoked while the redemption waits:
    the redemption is refused and the audit says why (`already_revoked`), not a misleading
    `concurrent_redemption` from the claim's own safety net."""
    keycloak = RecordingKeycloakAdmin()
    known_to_keycloak(keycloak, co)
    invited, invitation = co.employees["invited"], co.invitations["invited"]

    async with running(test_database, keycloak) as client:
        with superuser_engine.connect() as conn:  # an HR change of this person, in progress
            transaction = conn.begin()
            conn.execute(
                text("SELECT id FROM accesshub.employees WHERE id = :i FOR UPDATE"), {"i": invited.id}
            )
            redeem = asyncio.create_task(_redeem(client, co, None))
            await _until_waiting_on_locks(superuser_engine, 1)
            conn.execute(
                text("UPDATE accesshub.invitations SET status = 'revoked' WHERE id = :i"),
                {"i": invitation.id},
            )
            transaction.commit()
        response = await asyncio.wait_for(redeem, 30)

    assert response.status_code == 410
    assert [
        (r["outcome"], r["reason"]) for r in audit(superuser_engine, co.id, "invitation.replay_rejected")
    ] == [("denied", "already_revoked")]
    assert keycloak.calls == []  # nothing handed over


@pytest.mark.anyio
async def test_a_company_suspension_and_an_employee_reactivation_at_once_run_one_after_the_other(
    test_database, co, superuser_engine, tenants
) -> None:
    """T41 + lock order: the company suspension holds the COMPANY row from its first step, so an employee
    reactivation arriving meanwhile waits for it and then refuses (the company is no longer active). Without the
    company lock the two requests take the company and employee rows in opposite orders - a deadlock, and one of
    them fails with an error instead of a clear answer."""
    keycloak = RecordingKeycloakAdmin()
    known_to_keycloak(keycloak, co)
    keycloak.pauses["set_user_enabled"] = gate = Gate()  # the suspension is disabling its first identity
    target = co.employees["suspended"]

    async with running(test_database, keycloak) as client:
        suspend = asyncio.create_task(_suspend_company(client, co, bearer(tenants.platform_admin_sub)))
        await asyncio.wait_for(gate.reached.wait(), 10)
        reactivate = asyncio.create_task(_reactivate(client, co, None))  # authenticated while still active
        await _until_waiting_on_locks(superuser_engine, 1)
        gate.open()
        suspended, reactivated = await asyncio.wait_for(asyncio.gather(suspend, reactivate), 30)

    assert suspended.status_code == 200, suspended.text
    assert reactivated.status_code == 409, reactivated.text
    assert company_status(superuser_engine, co.id) == "suspended"
    assert employee_status(superuser_engine, target.id) == "suspended"
    assert kc_user(keycloak, co, "suspended")["enabled"] is False


# ------------------------------------------------------------------ H1: offboarding closes invitations


def test_offboarding_closes_the_open_invitation_so_its_link_stops_working(
    api, keycloak, co, superuser_engine
) -> None:
    known_to_keycloak(keycloak, co)
    invited, invitation = co.employees["invited"], co.invitations["invited"]

    response = api.client.post(f"/api/v1/employees/{invited.id}/offboard", headers=as_(co, "company_admin"))
    redeem = api.client.post(REDEEM, json={"token": invitation.token}, headers=xff())

    assert response.status_code == 200
    assert invitation_status(superuser_engine, invitation.id) == "revoked"
    (event,) = audit(superuser_engine, co.id, "invitation.revoked")
    assert event["details"]["reason"] == "offboarded" and event["target_id"] == invitation.id
    assert redeem.status_code == 410
    assert "set_user_state" not in keycloak.operations()


# ------------------------------------------------------------------ R-L2: revoking a redeemed invitation


def test_revoking_a_redeemed_invitation_disables_the_account_first(
    api, keycloak, co, superuser_engine
) -> None:
    known_to_keycloak(keycloak, co)
    invited = co.employees["invited"]
    kc_user(keycloak, co, "invited").update(enabled=True)  # the redemption enabled it
    keycloak.add_session(invited.keycloak_user_id)
    invitation_id = redeemed_invitation(superuser_engine, co)

    response = api.client.delete(
        f"/api/v1/employees/{invited.id}/invitations/{invitation_id}", headers=as_(co, "hr_manager")
    )

    assert response.status_code == 200, response.text
    assert invitation_status(superuser_engine, invitation_id) == "revoked"
    assert kc_user(keycloak, co, "invited")["enabled"] is False
    assert kc_user(keycloak, co, "invited")["sessions"] == []
    assert keycloak.operations() == ["set_user_enabled", "logout_user"]
    (event,) = audit(superuser_engine, co.id, "invitation.revoked")
    assert event["details"]["keycloak_account_disabled"] is True


def test_a_keycloak_failure_keeps_the_redeemed_invitation_and_reports_503(
    api, keycloak, co, superuser_engine
) -> None:
    known_to_keycloak(keycloak, co)
    invited = co.employees["invited"]
    invitation_id = redeemed_invitation(superuser_engine, co)
    keycloak.fail_on.add("logout_user")

    response = api.client.delete(
        f"/api/v1/employees/{invited.id}/invitations/{invitation_id}", headers=as_(co, "hr_manager")
    )

    assert response.status_code == 503
    assert invitation_status(superuser_engine, invitation_id) == "redeemed"  # nothing changed in the database
    (failure,) = audit(superuser_engine, co.id, "invitation.revoked")
    assert (failure["outcome"], failure["reason"]) == ("failure", "keycloak_unavailable")


def test_revoking_a_pending_invitation_does_not_touch_keycloak(api, keycloak, co, superuser_engine) -> None:
    known_to_keycloak(keycloak, co)
    invited, invitation = co.employees["invited"], co.invitations["invited"]

    response = api.client.delete(
        f"/api/v1/employees/{invited.id}/invitations/{invitation.id}", headers=as_(co, "hr_manager")
    )

    assert response.status_code == 200
    assert keycloak.calls == []  # a pending link never enabled anything
    (event,) = audit(superuser_engine, co.id, "invitation.revoked")
    assert event["details"]["keycloak_account_disabled"] is False


# ------------------------------------------------------------------ T41: company suspension reaches Keycloak


def _suspend_co(api, co, platform, status="suspended"):
    return api.client.patch(f"/api/v1/platform/companies/{co.id}", json={"status": status}, headers=platform)


def test_suspending_a_company_disables_every_identity_and_ends_its_sessions(
    api, keycloak, co, platform, superuser_engine
) -> None:
    known_to_keycloak(keycloak, co)

    response = _suspend_co(api, co, platform)

    assert response.status_code == 200 and response.json()["status"] == "suspended"
    assert company_status(superuser_engine, co.id) == "suspended"
    for person, employee in co.employees.items():
        user = keycloak.users[employee.keycloak_user_id]
        if employee.status == "offboarded":
            # disabled for good already:
            assert employee.keycloak_user_id not in keycloak.touched_ids(), person
        else:
            assert user["enabled"] is False and user["sessions"] == [], person
            ops = [
                (op, args[0]) for op, args in keycloak.calls if args and args[0] == employee.keycloak_user_id
            ]
            assert ops == [
                ("set_user_enabled", employee.keycloak_user_id),
                ("logout_user", employee.keycloak_user_id),
            ]
    locked = audit(superuser_engine, co.id, "employee.identity_locked")
    assert len(locked) == 6 and all(e["details"]["reason"] == "company_suspended" for e in locked)
    assert len(audit(superuser_engine, co.id, "company.suspended")) == 1


def test_reactivating_a_company_re_enables_only_active_employees(
    api, keycloak, co, platform, superuser_engine
) -> None:
    known_to_keycloak(keycloak, co)
    assert _suspend_co(api, co, platform).status_code == 200
    keycloak.calls.clear()

    response = _suspend_co(api, co, platform, status="active")

    assert response.status_code == 200 and response.json()["status"] == "active"
    enabled_again = {args[0] for op, args in keycloak.calls if op == "set_user_enabled" and args[1] is True}
    active = {e.keycloak_user_id for e in co.employees.values() if e.status == "active"}
    assert enabled_again == active and len(active) == 4
    for person in ("invited", "suspended", "offboarded"):
        assert kc_user(keycloak, co, person)["enabled"] is False, person  # invited people need a new link
    assert len(audit(superuser_engine, co.id, "employee.identity_unlocked")) == 4
    assert api.client.get("/api/v1/me", headers=as_(co, "employee")).status_code == 200


def test_a_keycloak_failure_during_suspension_changes_nothing_in_the_database_and_a_retry_completes(
    api, keycloak, co, platform, superuser_engine
) -> None:
    known_to_keycloak(keycloak, co)
    keycloak.fail_once.add("logout_user")

    failed = _suspend_co(api, co, platform)
    after_failure = company_status(superuser_engine, co.id)
    retried = _suspend_co(api, co, platform)

    assert failed.status_code == 503 and after_failure == "active"
    failures = [e for e in audit(superuser_engine, co.id, "company.suspended") if e["outcome"] == "failure"]
    assert len(failures) == 1 and failures[0]["reason"] == "keycloak_unavailable"
    assert retried.status_code == 200 and company_status(superuser_engine, co.id) == "suspended"
    assert all(keycloak.users[e.keycloak_user_id]["enabled"] is False for e in co.employees.values())


def test_repeating_a_suspension_re_applies_it_in_keycloak(
    api, keycloak, co, platform, superuser_engine
) -> None:
    known_to_keycloak(keycloak, co)
    assert _suspend_co(api, co, platform).status_code == 200
    kc_user(keycloak, co, "employee")["enabled"] = True  # e.g. re-enabled out of band, or a partial failure

    repeated = _suspend_co(api, co, platform)

    assert repeated.status_code == 200
    assert kc_user(keycloak, co, "employee")["enabled"] is False
    events = audit(superuser_engine, co.id, "company.suspended")
    assert [e["details"].get("repeated") for e in events] == [None, True]


class EnableFailsOnNthCall(RecordingKeycloakAdmin):
    def __init__(self, n: int) -> None:
        super().__init__()
        self.n, self.enables = n, 0

    async def set_user_enabled(self, user_id, enabled: bool) -> None:
        if enabled:
            self.enables += 1
            if self.enables == self.n:
                self._record("set_user_enabled", user_id, enabled)
                raise KeycloakUnavailable("simulated outage while enabling")
        await super().set_user_enabled(user_id, enabled)


def test_a_failed_reactivation_disables_again_what_it_enabled_and_keeps_the_company_suspended(
    api, co, platform, superuser_engine
) -> None:
    keycloak = EnableFailsOnNthCall(n=3)
    api.app.state.keycloak_admin = keycloak
    known_to_keycloak(keycloak, co)
    assert _suspend_co(api, co, platform).status_code == 200

    response = _suspend_co(api, co, platform, status="active")

    assert response.status_code == 503
    assert company_status(superuser_engine, co.id) == "suspended"
    assert all(user["enabled"] is False for user in keycloak.users.values())  # fewer rights, never more
    assert audit(superuser_engine, co.id, "employee.identity_unlocked") == []


@pytest.mark.anyio
async def test_reactivating_an_employee_is_refused_if_the_company_was_suspended_meanwhile(
    test_database, co, superuser_engine
) -> None:
    keycloak = RecordingKeycloakAdmin()
    known_to_keycloak(keycloak, co)
    target = co.employees["suspended"]
    async with running(test_database, keycloak) as client:
        with superuser_engine.connect() as conn:  # the company's suspension, in progress
            transaction = conn.begin()
            conn.execute(text("SELECT id FROM accesshub.companies WHERE id = :i FOR UPDATE"), {"i": co.id})
            task = asyncio.create_task(_reactivate(client, co, None))  # authenticated while still active
            await asyncio.sleep(HOLD_SECONDS)
            conn.execute(
                text("UPDATE accesshub.companies SET status = 'suspended' WHERE id = :i"), {"i": co.id}
            )
            transaction.commit()
        response = await asyncio.wait_for(task, 30)

    assert response.status_code == 409
    assert employee_status(superuser_engine, target.id) == "suspended"
    assert "set_user_enabled" not in keycloak.operations()  # never re-enabled inside a suspended company


# ------------------------------------------------------------------ R-M2: passkey removal ends OTHER sessions


def _with_passkeys(keycloak, co, person="employee"):
    known_to_keycloak(keycloak, co)
    removed, kept = (
        {"id": str(uuid.uuid4()), "label": "Lost laptop"},
        {"id": str(uuid.uuid4()), "label": "Phone"},
    )
    kc_user(keycloak, co, person)["credentials"] = [removed, kept]
    return removed, kept


def test_removing_a_passkey_ends_the_other_sessions_and_keeps_the_current_one(
    api, keycloak, mail, co, superuser_engine
) -> None:
    removed, kept = _with_passkeys(keycloak, co)
    user_id = co.employees["employee"].keycloak_user_id
    current = keycloak.add_session(user_id)
    lost_device = keycloak.add_session(user_id)
    colleague_sessions = list(kc_user(keycloak, co, "hr_manager")["sessions"])

    response = api.client.delete(f"{MINE}/{removed['id']}", headers=as_(co, "employee", sid=current))

    assert response.status_code == 204, response.text
    assert current in kc_user(keycloak, co, "employee")["sessions"]
    assert lost_device not in kc_user(keycloak, co, "employee")["sessions"]
    assert kc_user(keycloak, co, "employee")["sessions"] == [current]  # the seeded session ended too
    assert kc_user(keycloak, co, "hr_manager")["sessions"] == colleague_sessions  # nobody else touched
    assert kc_user(keycloak, co, "employee")["credentials"] == [kept]
    ops = keycloak.operations()
    assert ops.index("delete_session") < ops.index("delete_credential")  # sessions end first
    assert "logout_user" not in ops  # the requesting device stays signed in
    (event,) = audit(superuser_engine, co.id, "credential.removed")
    assert event["details"]["other_devices_signed_out"] == 2
    assert event["details"]["requesting_device_kept"] is True


def test_without_a_session_id_every_session_ends_fail_safe(api, keycloak, mail, co, superuser_engine) -> None:
    removed, _ = _with_passkeys(keycloak, co)
    user_id = co.employees["employee"].keycloak_user_id
    keycloak.add_session(user_id)

    # a token without `sid`:
    response = api.client.delete(f"{MINE}/{removed['id']}", headers=as_(co, "employee"))

    assert response.status_code == 204
    assert kc_user(keycloak, co, "employee")["sessions"] == []
    assert "logout_user" in keycloak.operations()
    (event,) = audit(superuser_engine, co.id, "credential.removed")
    assert event["details"]["other_devices_signed_out"] == "all"
    assert event["details"]["requesting_device_kept"] is False


def test_a_keycloak_failure_while_ending_sessions_deletes_nothing_and_a_retry_works(
    api, keycloak, mail, co, superuser_engine
) -> None:
    removed, kept = _with_passkeys(keycloak, co)
    user_id = co.employees["employee"].keycloak_user_id
    current = keycloak.add_session(user_id)
    keycloak.fail_once.add("list_user_sessions")

    failed = api.client.delete(f"{MINE}/{removed['id']}", headers=as_(co, "employee", sid=current))
    still_there = list(kc_user(keycloak, co, "employee")["credentials"])
    retried = api.client.delete(f"{MINE}/{removed['id']}", headers=as_(co, "employee", sid=current))

    assert failed.status_code == 503
    assert still_there == [removed, kept]  # nothing was deleted: the same request can be sent again
    assert retried.status_code == 204
    assert kc_user(keycloak, co, "employee")["credentials"] == [kept]
    assert kc_user(keycloak, co, "employee")["sessions"] == [current]


def test_a_failed_second_sweep_still_removes_the_passkey_and_is_audited(
    api, keycloak, mail, co, superuser_engine
) -> None:
    removed, kept = _with_passkeys(keycloak, co)
    current = keycloak.add_session(co.employees["employee"].keycloak_user_id)

    original, sweeps = keycloak.list_user_sessions, []

    async def second_sweep_fails(user_id):
        sweeps.append(user_id)
        if len(sweeps) == 2:
            raise KeycloakUnavailable("simulated outage on the second sweep")
        return await original(user_id)

    keycloak.list_user_sessions = second_sweep_fails  # type: ignore[method-assign]

    response = api.client.delete(f"{MINE}/{removed['id']}", headers=as_(co, "employee", sid=current))

    assert response.status_code == 204
    assert kc_user(keycloak, co, "employee")["credentials"] == [kept]
    (failure,) = audit(superuser_engine, co.id, "credential.sessions_ended")
    assert (failure["outcome"], failure["reason"]) == ("failure", "keycloak_unavailable")


def test_a_removed_passkey_cannot_be_removed_or_listed_again(api, keycloak, mail, co) -> None:
    removed, kept = _with_passkeys(keycloak, co)
    current = keycloak.add_session(co.employees["employee"].keycloak_user_id)
    headers = as_(co, "employee", sid=current)

    assert api.client.delete(f"{MINE}/{removed['id']}", headers=headers).status_code == 204
    listed = api.client.get(MINE, headers=headers).json()
    again = api.client.delete(f"{MINE}/{removed['id']}", headers=headers)

    assert [p["label"] for p in listed] == ["Phone"]
    assert again.status_code == 404


def test_a_stale_sign_in_still_needs_step_up_before_any_session_is_ended(api, keycloak, mail, co) -> None:
    removed, _ = _with_passkeys(keycloak, co)
    current = keycloak.add_session(co.employees["employee"].keycloak_user_id)

    response = api.client.delete(
        f"{MINE}/{removed['id']}", headers=as_(co, "employee", sid=current, auth_time=int(time.time()) - 600)
    )

    assert response.status_code == 401
    assert keycloak.calls == []  # unchanged rule: nothing happens without a recent sign-in
