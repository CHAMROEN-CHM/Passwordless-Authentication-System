"""Migration 0007 (Phase 6, ADR-0009): what the DATABASE itself guarantees about privileged access requests.

Raw SQL, no FastAPI code: as the real runtime role `accesshub_app` inside one company's context (like
test_rls.py), and as the superuser - who ignores row-level security - to show the trigger and the constraints
hold for every role. Runs against `accesshub_test` only; every test leaves it at the head revision.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError

from tests.support.database import BACKEND_DIR, TestDatabase, sync_engine
from tests.support.migrations import stashed_access_requests
from tests.support.rls import PERMISSION_DENIED, RLS_VIOLATION, attempt, count, use_context
from tests.support.seed import SeededCompany, seed_access_request, seed_company

pytestmark = pytest.mark.integration

HEAD = "0008_access_request_permissions"  # the newest revision (Phase 7); this file tests what 0007 built
PREVIOUS = "0006_hr_app_access_role"
TABLE = "accesshub.privileged_access_requests"
REASON = "Needed for the payroll fix"


@pytest.fixture(scope="module")
def superuser(test_database: TestDatabase) -> Iterator[Engine]:
    engine = sync_engine(test_database.superuser_url)
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def app_engine(test_database: TestDatabase) -> Iterator[Engine]:
    engine = sync_engine(test_database.app_settings.database_url())
    yield engine
    engine.dispose()


@pytest.fixture
def co(superuser: Engine) -> SeededCompany:
    """A fresh company per test: its people have no open request yet."""
    with superuser.begin() as conn:
        return seed_company(conn, f"pam{uuid.uuid4().hex[:6]}")


@pytest.fixture(scope="module")
def other(superuser: Engine) -> SeededCompany:
    with superuser.begin() as conn:
        return seed_company(conn, f"pamx{uuid.uuid4().hex[:6]}")


@pytest.fixture
def app(app_engine: Engine, co: SeededCompany) -> Iterator[Connection]:
    """The runtime role inside `co`'s tenant context; one transaction, rolled back at the end."""
    with app_engine.connect() as connection:
        use_context(connection, company=co.id)
        yield connection


def _id(company: SeededCompany, person: str) -> uuid.UUID:
    return company.employees[person].id


def ask(conn: Connection, company: SeededCompany, person: str, role: str = "it_admin", minutes: int = 60):
    """INSERT exactly the columns the runtime role may supply; everything else comes from the database."""
    return conn.execute(
        text(
            f"INSERT INTO {TABLE} (company_id, employee_id, role, duration_minutes, reason)"  # noqa: S608
            " VALUES (:c, :e, :r, :m, :why) RETURNING id"
        ),
        {"c": company.id, "e": _id(company, person), "r": role, "m": minutes, "why": REASON},
    ).scalar_one()


def row(conn: Connection, request_id) -> dict:
    return dict(
        conn.execute(
            text(
                "SELECT *, now() AS db_now, expires_at - decided_at AS window,"  # noqa: S608
                f" requested_at + interval '24 hours' AS pending_end FROM {TABLE} WHERE id = :i"
            ),
            {"i": request_id},
        )
        .mappings()
        .one()
    )


def change(conn: Connection, request_id, **values) -> Exception | int:
    """One UPDATE inside a savepoint (rolled back): the error, or the number of rows it changed."""
    assignments = ", ".join(f"{column} = :{column}" for column in values)  # column names from this file only
    return attempt(conn, f"UPDATE {TABLE} SET {assignments} WHERE id = :rid", {**values, "rid": request_id})  # noqa: S608


def refused(outcome, message: str) -> bool:
    return isinstance(outcome, IntegrityError | ProgrammingError) and message in str(outcome)


# ------------------------------------------------------------------ structure


def test_head_is_0007_with_forced_rls_one_tenant_policy_and_the_status_trigger(superuser) -> None:
    with superuser.connect() as su:
        assert su.execute(text("SELECT version_num FROM accesshub.alembic_version")).scalar_one() == HEAD
        assert su.execute(
            text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = to_regclass(:t)"),
            {"t": TABLE},
        ).one() == (True, True)
        policies = su.execute(
            text(
                "SELECT policyname, cmd, qual, with_check FROM pg_policies"
                " WHERE schemaname = 'accesshub' AND tablename = 'privileged_access_requests'"
            )
        ).all()
        assert [(p.policyname, p.cmd) for p in policies] == [("privileged_access_requests_tenant", "ALL")]
        assert "current_company_id()" in policies[0].qual and "current_company_id()" in policies[0].with_check
        triggers = su.execute(
            text("SELECT tgname FROM pg_trigger WHERE tgrelid = to_regclass(:t) AND NOT tgisinternal"),
            {"t": TABLE},
        ).scalars()
        assert list(triggers) == ["privileged_access_requests_status_rules"]
        # Nobody but the table owner may run the trigger function directly.
        assert not su.execute(
            text(
                "SELECT has_function_privilege('accesshub_app',"
                " 'accesshub.enforce_privileged_access_rules()', 'EXECUTE')"
            )
        ).scalar_one()


# ------------------------------------------------------------------ creating a request


def test_the_runtime_role_creates_only_pending_requests_stamped_by_the_database(app, co) -> None:
    created = row(app, ask(app, co, "employee"))

    assert created["status"] == "pending"
    assert created["requested_at"] == created["db_now"]  # the database clock, this very transaction
    for column in ("decided_by_employee_id", "decided_at", "expires_at", "closed_at", "close_reason"):
        assert created[column] is None, column

    for column, value in (
        ("status", "'approved'"),
        ("requested_at", "now() - interval '1 hour'"),
        ("expires_at", "now() + interval '1 year'"),
        ("decided_at", "now()"),
        ("decided_by_employee_id", ":a"),
        ("id", "gen_random_uuid()"),
    ):
        outcome = attempt(
            app,
            f"INSERT INTO {TABLE} (company_id, employee_id, role, duration_minutes, reason, {column})"  # noqa: S608
            f" VALUES (:c, :e, 'hr_manager', 60, :why, {value})",
            {"c": co.id, "e": _id(co, "hr_manager"), "why": REASON, "a": _id(co, "company_admin")},
        )
        assert refused(outcome, PERMISSION_DENIED), column


@pytest.mark.parametrize(
    "role, minutes, reason",
    [
        ("company_admin", 60, REASON),  # decision Q2: never temporary
        ("hr_app_user", 60, REASON),
        ("platform_admin", 60, REASON),
        ("it_admin", 45, REASON),  # decision Q4: 15, 30, 60, 120 or 240 only
        ("it_admin", 0, REASON),
        ("it_admin", 241, REASON),
        ("it_admin", 60, "too short"),
        ("it_admin", 60, "x" * 501),
    ],
)
def test_only_two_roles_five_durations_and_a_real_reason(app, co, role, minutes, reason) -> None:
    outcome = attempt(
        app,
        f"INSERT INTO {TABLE} (company_id, employee_id, role, duration_minutes, reason)"  # noqa: S608
        " VALUES (:c, :e, :r, :m, :why)",
        {"c": co.id, "e": _id(co, "employee"), "r": role, "m": minutes, "why": reason},
    )
    assert isinstance(outcome, IntegrityError) and isinstance(outcome.orig, psycopg.errors.CheckViolation)


def test_one_open_request_per_employee(app, co) -> None:
    ask(app, co, "employee", "it_admin")

    second = attempt(
        app,
        f"INSERT INTO {TABLE} (company_id, employee_id, role, duration_minutes, reason)"  # noqa: S608
        " VALUES (:c, :e, 'hr_manager', 30, :why)",
        {"c": co.id, "e": _id(co, "employee"), "why": REASON},
    )
    assert isinstance(second, IntegrityError) and isinstance(second.orig, psycopg.errors.UniqueViolation)
    assert ask(app, co, "it_admin", "hr_manager")  # another person is not affected


# ------------------------------------------------------------------ deciding


def test_an_administrator_approves_and_the_database_sets_the_window(app, co) -> None:
    request_id = ask(app, co, "employee", "hr_manager", minutes=120)

    app.execute(
        text(f"UPDATE {TABLE} SET status = 'approved', decided_by_employee_id = :a WHERE id = :i"),  # noqa: S608
        {"a": _id(co, "company_admin"), "i": request_id},
    )

    approved = row(app, request_id)
    assert approved["status"] == "approved"
    assert approved["decided_at"] == approved["db_now"]
    assert approved["window"].total_seconds() == 120 * 60  # expires_at = decided_at + the requested duration
    assert approved["closed_at"] is None


def test_the_database_ignores_any_window_the_caller_tries_to_supply(superuser, co) -> None:
    """Even a role that bypasses RLS and every grant cannot choose expires_at: the trigger writes it."""
    with superuser.begin() as su:
        request_id = seed_access_request(su, co, "employee", shape="pending", minutes=15)
        su.execute(
            text(
                f"UPDATE {TABLE} SET status = 'approved', decided_by_employee_id = :a,"  # noqa: S608
                " decided_at = now() + interval '1 day', expires_at = now() + interval '10 years' WHERE id = :i"
            ),
            {"a": _id(co, "company_admin"), "i": request_id},
        )
        approved = row(su, request_id)
    assert approved["decided_at"] == approved["db_now"]
    assert approved["window"].total_seconds() == 15 * 60


def test_nobody_decides_their_own_request(app, co) -> None:
    request_id = ask(app, co, "company_admin", "it_admin")  # possible in SQL; the API refuses it earlier
    for status in ("approved", "rejected"):
        outcome = change(app, request_id, status=status, decided_by_employee_id=_id(co, "company_admin"))
        assert refused(outcome, "someone other than the requester") or refused(
            outcome, "privileged_access_requests_no_self_decision"
        ), status


@pytest.mark.parametrize("decider", ["hr_manager", "it_admin", "employee", "suspended", "invited"])
def test_only_an_active_company_administrator_decides(app, co, decider) -> None:
    requester = "it_admin" if decider == "employee" else "employee"  # never the decider themselves
    request_id = ask(app, co, requester, "hr_manager" if requester == "it_admin" else "it_admin")
    outcome = change(app, request_id, status="approved", decided_by_employee_id=_id(co, decider))
    assert refused(outcome, "only an active company administrator")


def test_an_administrator_of_another_company_cannot_decide(app, co, other) -> None:
    request_id = ask(app, co, "employee", "it_admin")
    outcome = change(app, request_id, status="approved", decided_by_employee_id=_id(other, "company_admin"))
    assert isinstance(outcome, IntegrityError)  # the composite foreign key (company_id, decider)


def test_a_suspended_administrator_cannot_decide(superuser, app, co) -> None:
    with superuser.begin() as su:
        su.execute(text("UPDATE accesshub.employees SET status = 'suspended' WHERE id = :a"), {"a": _id(co, "company_admin")})
    request_id = ask(app, co, "employee", "it_admin")
    outcome = change(app, request_id, status="approved", decided_by_employee_id=_id(co, "company_admin"))
    assert refused(outcome, "only an active company administrator")


def test_only_an_active_employee_can_be_approved(superuser, co) -> None:
    with superuser.begin() as su:
        request_id = seed_access_request(su, co, "employee", shape="pending")
        su.execute(text("UPDATE accesshub.employees SET status = 'suspended' WHERE id = :e"), {"e": _id(co, "employee")})
        outcome = change(su, request_id, status="approved", decided_by_employee_id=_id(co, "company_admin"))
        assert refused(outcome, "temporary access is only for active employees")
        # Rejecting is still possible: it grants nothing.
        assert change(su, request_id, status="rejected", decided_by_employee_id=_id(co, "company_admin")) == 1


# ------------------------------------------------------------------ the database clock decides every step


def test_a_pending_request_can_only_be_decided_within_24_hours(superuser, co) -> None:
    admin = _id(co, "company_admin")
    with superuser.begin() as su:
        request_id = seed_access_request(su, co, "employee", shape="stale_pending")
        for status, extra in (
            ("approved", {"decided_by_employee_id": admin}),
            ("rejected", {"decided_by_employee_id": admin}),
            ("cancelled", {"closed_by_employee_id": _id(co, "employee"), "close_reason": "requester"}),
        ):
            assert refused(change(su, request_id, status=status, **extra), "is not allowed now"), status
        su.execute(text(f"UPDATE {TABLE} SET status = 'expired' WHERE id = :i"), {"i": request_id})  # noqa: S608
        expired = row(su, request_id)
    assert expired["closed_at"] == expired["pending_end"]  # when it really stopped counting


def test_a_request_still_inside_its_24_hours_cannot_be_called_expired(superuser, co) -> None:
    with superuser.begin() as su:
        request_id = seed_access_request(su, co, "employee", shape="pending")
        assert refused(change(su, request_id, status="expired"), "is not allowed now")


def test_a_running_grant_can_be_revoked_but_not_called_expired(superuser, co) -> None:
    with superuser.begin() as su:
        request_id = seed_access_request(su, co, "employee", shape="running")
        assert refused(change(su, request_id, status="expired"), "is not allowed now")
        su.execute(
            text(
                f"UPDATE {TABLE} SET status = 'revoked', closed_by_employee_id = :a,"  # noqa: S608
                " close_reason = 'administrator' WHERE id = :i"
            ),
            {"a": _id(co, "company_admin"), "i": request_id},
        )
        revoked = row(su, request_id)
    assert revoked["closed_at"] == revoked["db_now"]


def test_a_grant_whose_time_is_over_can_only_be_called_expired(superuser, co) -> None:
    with superuser.begin() as su:
        request_id = seed_access_request(su, co, "employee", shape="over")
        outcome = change(
            su, request_id, status="revoked", closed_by_employee_id=_id(co, "company_admin"), close_reason="administrator"
        )
        assert refused(outcome, "is not allowed now")
        su.execute(text(f"UPDATE {TABLE} SET status = 'expired' WHERE id = :i"), {"i": request_id})  # noqa: S608
        expired = row(su, request_id)
    assert expired["closed_at"] == expired["expires_at"]


@pytest.mark.parametrize(
    "shape, to_status",
    [
        ("running", "pending"),
        ("running", "approved"),  # e.g. a second approval moving the window
        ("running", "rejected"),
        ("running", "cancelled"),
        ("expired", "pending"),
        ("expired", "approved"),
    ],
)
def test_the_status_only_ever_moves_forward(superuser, co, shape, to_status) -> None:
    with superuser.begin() as su:
        request_id = seed_access_request(su, co, "employee", shape=shape)
        outcome = change(su, request_id, status=to_status, decided_by_employee_id=_id(co, "company_admin"))
        assert isinstance(outcome, IntegrityError), (shape, to_status)


@pytest.mark.parametrize(
    "column, value",
    [
        ("role", "hr_manager"),
        ("duration_minutes", 240),
        ("reason", "A different reason entirely"),
        ("employee_id", None),
        ("requested_at", None),
    ],
)
def test_what_was_requested_never_changes(superuser, app, co, column, value) -> None:
    request_id = ask(app, co, "employee", "it_admin", minutes=15)
    if value is None:
        value = _id(co, "it_admin") if column == "employee_id" else None
    if column == "requested_at":
        runtime = attempt(app, f"UPDATE {TABLE} SET requested_at = now() + interval '1 day' WHERE id = :i", {"i": request_id})  # noqa: S608
    else:
        runtime = change(app, request_id, **{column: value})
    assert refused(runtime, PERMISSION_DENIED)  # the runtime role has no UPDATE right on it

    with superuser.begin() as su:  # and the trigger stops even a role that has every right
        seeded = seed_access_request(su, co, "it_admin", shape="pending")
        if column == "requested_at":
            owner = attempt(su, f"UPDATE {TABLE} SET requested_at = now() - interval '1 day' WHERE id = :i", {"i": seeded})  # noqa: S608
        else:
            owner = change(su, seeded, **{column: value if column != "employee_id" else _id(co, "hr_manager")})
        assert refused(owner, "can never change"), column


@pytest.mark.parametrize("column", ["decided_at", "expires_at", "closed_at"])
def test_outcome_timestamps_belong_to_the_database(app, co, column) -> None:
    request_id = ask(app, co, "employee")
    outcome = attempt(app, f"UPDATE {TABLE} SET {column} = now() WHERE id = :i", {"i": request_id})  # noqa: S608
    assert refused(outcome, PERMISSION_DENIED)


# ------------------------------------------------------------------ who closes it, and why


def test_close_reasons_name_the_right_person(superuser, co) -> None:
    employee, admin, hr = _id(co, "employee"), _id(co, "company_admin"), _id(co, "hr_manager")
    with superuser.begin() as su:
        pending = seed_access_request(su, co, "employee", shape="pending")
        running = seed_access_request(su, co, "it_admin", shape="running", role="hr_manager")
        wrong = [
            (pending, {"status": "cancelled", "closed_by_employee_id": hr, "close_reason": "requester"}),
            (pending, {"status": "cancelled", "closed_by_employee_id": admin, "close_reason": "administrator"}),
            (pending, {"status": "cancelled", "close_reason": "employee_suspended"}),  # who did it?
            (pending, {"status": "cancelled", "closed_by_employee_id": hr, "close_reason": "company_suspended"}),
            (pending, {"status": "cancelled", "closed_by_employee_id": employee}),  # why?
            (running, {"status": "revoked", "closed_by_employee_id": _id(co, "it_admin"), "close_reason": "administrator"}),
            (running, {"status": "revoked", "closed_by_employee_id": hr, "close_reason": "administrator"}),
            (running, {"status": "revoked", "closed_by_employee_id": hr, "close_reason": "made_up"}),
        ]
        for request_id, values in wrong:
            assert isinstance(change(su, request_id, **values), IntegrityError), values
        right = [
            (pending, {"status": "cancelled", "closed_by_employee_id": employee, "close_reason": "requester"}),
            (pending, {"status": "cancelled", "closed_by_employee_id": hr, "close_reason": "employee_suspended"}),
            (pending, {"status": "cancelled", "close_reason": "company_suspended"}),
            (running, {"status": "revoked", "closed_by_employee_id": admin, "close_reason": "administrator"}),
            (running, {"status": "revoked", "closed_by_employee_id": _id(co, "it_admin"), "close_reason": "requester"}),
        ]
        for request_id, values in right:
            assert change(su, request_id, **values) == 1, values


def test_history_cannot_be_deleted(app, co) -> None:
    ask(app, co, "employee")
    for statement in (f"DELETE FROM {TABLE}", f"TRUNCATE {TABLE}"):  # noqa: S608
        assert refused(attempt(app, statement), PERMISSION_DENIED), statement


# ------------------------------------------------------------------ company isolation (row-level security)


def test_each_company_sees_and_changes_only_its_own_requests(app, co, other, superuser) -> None:
    with superuser.begin() as su:
        theirs = seed_access_request(su, other, "employee", shape="pending")

    assert count(app, f"SELECT count(*) FROM {TABLE} WHERE company_id <> :c", {"c": co.id}) == 0  # noqa: S608
    assert count(app, f"SELECT count(*) FROM {TABLE} WHERE id = :i", {"i": theirs}) == 0  # noqa: S608
    assert change(app, theirs, status="cancelled", close_reason="company_suspended") == 0
    smuggled = attempt(
        app,
        f"INSERT INTO {TABLE} (company_id, employee_id, role, duration_minutes, reason)"  # noqa: S608
        " VALUES (:c, :e, 'it_admin', 60, :why)",
        {"c": other.id, "e": _id(other, "hr_manager"), "why": REASON},
    )
    assert refused(smuggled, RLS_VIOLATION)
    foreign_person = attempt(
        app,
        f"INSERT INTO {TABLE} (company_id, employee_id, role, duration_minutes, reason)"  # noqa: S608
        " VALUES (:c, :e, 'it_admin', 60, :why)",
        {"c": co.id, "e": _id(other, "hr_manager"), "why": REASON},
    )
    assert isinstance(foreign_person, IntegrityError)  # composite foreign key: a person of THIS company only

    with superuser.connect() as su:
        assert row(su, theirs)["status"] == "pending"


def test_without_a_tenant_context_nothing_is_visible(app_engine) -> None:
    with app_engine.connect() as bare:
        assert count(bare, f"SELECT count(*) FROM {TABLE}") == 0  # noqa: S608


# ------------------------------------------------------------------ downgrade


def _alembic(test_database: TestDatabase, action: str, revision: str) -> None:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    engine = sync_engine(test_database.owner_url)
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            config.attributes["app_role"] = test_database.app_settings.db_app_user
            getattr(command, action)(config, revision)
    finally:
        engine.dispose()


def _state(superuser: Engine) -> dict[str, object]:
    with superuser.connect() as su:
        return {
            "version": su.execute(text("SELECT version_num FROM accesshub.alembic_version")).scalar_one(),
            "table": su.execute(text(f"SELECT to_regclass('{TABLE}') IS NOT NULL")).scalar_one(),
            "rows": su.execute(text(f"SELECT count(*) FROM {TABLE}")).scalar_one()  # noqa: S608
            if su.execute(text(f"SELECT to_regclass('{TABLE}') IS NOT NULL")).scalar_one()
            else None,
            "forced": su.execute(
                text("SELECT relforcerowsecurity FROM pg_class WHERE oid = to_regclass(:t)"), {"t": TABLE}
            ).scalar_one_or_none(),
            "function": su.execute(
                text("SELECT to_regprocedure('accesshub.enforce_privileged_access_rules()') IS NOT NULL")
            ).scalar_one(),
            "other_privileges": su.execute(
                text(
                    "SELECT table_name, grantee, privilege_type, column_name FROM information_schema.column_privileges"
                    " WHERE table_schema = 'accesshub' AND table_name <> 'privileged_access_requests' ORDER BY 1, 2, 3, 4"
                )
            ).all(),
        }


def test_downgrade_refuses_while_any_row_exists_even_one_the_owner_could_not_see(test_database, superuser) -> None:
    """Every seeded company holds a request; the migration owner is under FORCEd RLS with no tenant context, so
    a naive emptiness check would see nothing and drop them. The real check switches FORCE off first."""
    before = _state(superuser)
    assert before["rows"] > 0

    with pytest.raises(OperationalError) as stopped:
        _alembic(test_database, "downgrade", PREVIOUS)

    assert isinstance(stopped.value.orig, psycopg.errors.ObjectInUse)
    assert _state(superuser) == before  # version, rows, FORCE RLS and every privilege: all exactly as before


def test_upgrade_and_downgrade_round_trip_on_an_empty_table(test_database, superuser) -> None:
    with stashed_access_requests(superuser):
        at_head = _state(superuser)
        try:
            _alembic(test_database, "downgrade", PREVIOUS)
            down = _state(superuser)
            assert (down["version"], down["table"], down["function"]) == (PREVIOUS, False, False)
            assert down["other_privileges"] == at_head["other_privileges"]  # nothing else changed

            _alembic(test_database, "upgrade", HEAD)
            assert _state(superuser) == at_head
        finally:
            if _state(superuser)["version"] != HEAD:
                _alembic(test_database, "upgrade", HEAD)
