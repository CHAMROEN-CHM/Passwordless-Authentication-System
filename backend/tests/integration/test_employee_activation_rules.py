"""Phase 3.5 (migration 0005): the DATABASE alone decides when an invited employee becomes active.

Raw SQL as the real runtime role `accesshub_app` (no FastAPI code) against `accesshub_test`, plus two
checks as the superuser: the trigger binds every role, not only the API's.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import IntegrityError, ProgrammingError

from tests.support.database import TestDatabase, sync_engine
from tests.support.rls import PERMISSION_DENIED, attempt, use_context
from tests.support.seed import (
    SeededCompany,
    SeededInvitation,
    seed_company,
    seed_invitation,
    seed_invited_employee,
)

pytestmark = pytest.mark.integration

COMPLETE = "UPDATE accesshub.invitations SET status = 'completed' WHERE id = :i RETURNING completed_at"
ACTIVATE = "UPDATE accesshub.employees SET status = 'active' WHERE id = :e RETURNING activated_at"
ONLY_BY_COMPLETING = "invited -> active needs an invitation completed in this same transaction"
DATABASE_ONLY = "activated_at is written by the database during activation only"


@dataclass
class World:
    acme: SeededCompany
    beta: SeededCompany
    ready: SeededInvitation  # Acme "ready": invited, invitation redeemed 5 minutes ago
    other: SeededInvitation  # Acme "other": the same, a second person
    beta_ready: SeededInvitation  # Beta "ready"


@pytest.fixture(scope="module")
def superuser(test_database: TestDatabase) -> Iterator[Engine]:
    engine = sync_engine(test_database.superuser_url)
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def world(superuser: Engine) -> World:
    with superuser.begin() as conn:
        acme, beta = seed_company(conn, "acme"), seed_company(conn, "beta")
        for company in (acme, beta):
            seed_invited_employee(conn, company, "ready")
        seed_invited_employee(conn, acme, "other")
        seed_invited_employee(conn, acme, "completed_earlier")
        seed_invitation(
            conn, acme, "completed_earlier", status="completed"
        )  # finished in an EARLIER transaction
        return World(
            acme,
            beta,
            seed_invitation(conn, acme, "ready", status="redeemed"),
            seed_invitation(conn, acme, "other", status="redeemed"),
            seed_invitation(conn, beta, "ready", status="redeemed"),
        )


@pytest.fixture(scope="module")
def app_engine(test_database: TestDatabase) -> Iterator[Engine]:
    engine = sync_engine(test_database.app_settings.database_url())
    yield engine
    engine.dispose()


@pytest.fixture
def acme_conn(app_engine: Engine, world: World) -> Iterator[Connection]:
    """The runtime role inside Acme's tenant context. Everything is rolled back afterwards."""
    with app_engine.connect() as conn:
        transaction = conn.begin()
        use_context(conn, company=world.acme.id)
        yield conn
        transaction.rollback()


def _id(world: World, label: str) -> uuid.UUID:
    return world.acme.employees[label].id


# ------------------------------------------------------------------ the application cannot touch activated_at


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE accesshub.employees SET activated_at = now() WHERE id = :e",
        "UPDATE accesshub.employees SET activated_at = NULL WHERE id = :e",
        "UPDATE accesshub.employees SET activated_at = now() - interval '1 year' WHERE id = :e",
        "UPDATE accesshub.employees SET status = 'active', activated_at = now() WHERE id = :e",
    ],
)
def test_the_runtime_role_cannot_write_activated_at(acme_conn, world, statement) -> None:
    for label in ("ready", "employee"):  # an invited and an already active employee
        result = attempt(acme_conn, statement, {"e": _id(world, label)})
        assert isinstance(result, ProgrammingError) and PERMISSION_DENIED in str(result), label


def test_not_even_the_superuser_can_set_activated_at_by_hand(superuser, world) -> None:
    with superuser.connect() as conn:
        result = attempt(
            conn,
            "UPDATE accesshub.employees SET activated_at = now() WHERE id = :e",
            {"e": _id(world, "employee")},
        )
    assert isinstance(result, IntegrityError) and DATABASE_ONLY in str(result)


# ------------------------------------------------------------------ invited -> active only through a completed invitation


def test_an_invited_employee_cannot_simply_be_set_active(acme_conn, world) -> None:
    result = attempt(
        acme_conn, ACTIVATE, {"e": _id(world, "ready")}
    )  # invitation only REDEEMED, not completed

    assert isinstance(result, IntegrityError) and ONLY_BY_COMPLETING in str(result)


def test_completing_the_invitation_in_the_same_transaction_activates_with_the_database_clock(
    acme_conn, world
) -> None:
    completed_at = acme_conn.execute(text(COMPLETE), {"i": world.ready.id}).scalar_one()
    activated_at = acme_conn.execute(text(ACTIVATE), {"e": _id(world, "ready")}).scalar_one()
    transaction_time = acme_conn.execute(text("SELECT now()")).scalar_one()

    # The application supplied NO time: both come from the database clock of this one transaction.
    assert activated_at == completed_at == transaction_time


def test_an_invitation_completed_in_an_earlier_transaction_does_not_count(acme_conn, world) -> None:
    result = attempt(acme_conn, ACTIVATE, {"e": _id(world, "completed_earlier")})

    assert isinstance(result, IntegrityError) and ONLY_BY_COMPLETING in str(result)


def test_completing_someone_elses_invitation_does_not_activate_you(acme_conn, world) -> None:
    acme_conn.execute(text(COMPLETE), {"i": world.other.id})  # "other" completes theirs ...

    result = attempt(acme_conn, ACTIVATE, {"e": _id(world, "ready")})  # ... "ready" tries to ride on it

    assert isinstance(result, IntegrityError) and ONLY_BY_COMPLETING in str(result)


def test_another_companys_employee_cannot_even_be_reached(acme_conn, world) -> None:
    beta_employee = world.beta.employees["ready"].id

    assert attempt(acme_conn, COMPLETE, {"i": world.beta_ready.id}) == 0  # RLS: Beta's rows are invisible
    assert attempt(acme_conn, ACTIVATE, {"e": beta_employee}) == 0


# ------------------------------------------------------------------ everything else is unchanged


def test_reactivating_a_suspended_employee_still_works_and_keeps_activated_at(acme_conn, world) -> None:
    suspended = _id(world, "suspended")
    before = acme_conn.execute(
        text("SELECT activated_at FROM accesshub.employees WHERE id = :e"), {"e": suspended}
    ).scalar_one()

    after = acme_conn.execute(text(ACTIVATE), {"e": suspended}).scalar_one()

    assert after == before


def test_ordinary_updates_of_an_invited_employee_are_not_affected(acme_conn, world) -> None:
    assert (
        attempt(
            acme_conn,
            "UPDATE accesshub.employees SET job_title = 'Engineer' WHERE id = :e",
            {"e": _id(world, "ready")},
        )
        == 1
    )


# ------------------------------------------------------------------ creating employees (INSERT privileges)

# Every statement below names a column the runtime role must NOT be able to supply on INSERT.
PROTECTED_INSERTS = {
    "status = 'active'": (
        "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name, status)"
        " VALUES (:c, :sub, :email, 'New', 'Hire', 'active')"
    ),
    "status = 'invited' (even the default value)": (
        "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name, status)"
        " VALUES (:c, :sub, :email, 'New', 'Hire', 'invited')"
    ),
    "status active + activated_at": (
        "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name, status, activated_at)"
        " VALUES (:c, :sub, :email, 'New', 'Hire', 'active', now())"
    ),
    "activated_at": (
        "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name, activated_at)"
        " VALUES (:c, :sub, :email, 'New', 'Hire', now())"
    ),
    "offboarded_at": (
        "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name, offboarded_at)"
        " VALUES (:c, :sub, :email, 'New', 'Hire', now())"
    ),
    "created_at": (
        "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name, created_at)"
        " VALUES (:c, :sub, :email, 'New', 'Hire', now() - interval '1 year')"
    ),
    "updated_at": (
        "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name, updated_at)"
        " VALUES (:c, :sub, :email, 'New', 'Hire', now())"
    ),
}
LEGITIMATE_INSERT = (
    "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name, job_title, department_id)"
    " VALUES (:c, :sub, :email, 'New', 'Hire', 'Analyst', :d)"
    " RETURNING status, activated_at, offboarded_at, created_at = now() AS database_clock"
)


def _new_hire(world: World) -> dict:
    return {"c": world.acme.id, "sub": uuid.uuid4(), "email": f"new.{uuid.uuid4().hex[:8]}@acme.test"}


def test_the_runtime_role_creates_an_employee_with_only_the_permitted_columns(acme_conn, world) -> None:
    row = acme_conn.execute(
        text(LEGITIMATE_INSERT), {**_new_hire(world), "d": world.acme.departments["finance"]}
    ).one()

    assert row.status == "invited"  # the database default, never a value the API chose
    assert row.activated_at is None and row.offboarded_at is None
    assert row.database_clock is True


@pytest.mark.parametrize("statement", list(PROTECTED_INSERTS.values()), ids=list(PROTECTED_INSERTS))
def test_the_runtime_role_cannot_insert_protected_columns(acme_conn, world, statement) -> None:
    result = attempt(acme_conn, statement, _new_hire(world))

    assert isinstance(result, ProgrammingError) and PERMISSION_DENIED in str(result)


def test_the_runtime_role_has_no_table_level_insert_on_employees(superuser, test_database) -> None:
    """Fails if anyone restores the broad grant (or adds a protected column to the column grant)."""
    role = test_database.app_settings.db_app_user
    with superuser.connect() as su:
        has = lambda sql, **p: su.execute(text(sql), {"r": role, **p}).scalar_one()  # noqa: E731
        assert has("SELECT has_table_privilege(:r, 'accesshub.employees', 'INSERT')") is False
        for column in ("status", "activated_at", "offboarded_at", "created_at", "updated_at"):
            assert (
                has("SELECT has_column_privilege(:r, 'accesshub.employees', :c, 'INSERT')", c=column) is False
            )
        table_acl = has(
            "SELECT array_to_string(array_agg(a.privilege_type ORDER BY a.privilege_type), ',')"
            " FROM pg_class c, aclexplode(c.relacl) a WHERE c.oid = 'accesshub.employees'::regclass"
            " AND a.grantee = CAST(:r AS regrole)"
        )
        assert table_acl == "SELECT"  # table level: read only; INSERT exists solely per column
