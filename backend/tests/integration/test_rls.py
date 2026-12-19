"""Layer 1 of the cross-tenant proof: the DATABASE ALONE isolates companies.

Every test connects as the real runtime role `accesshub_app` and runs raw SQL - no FastAPI code is
involved - against the dedicated `accesshub_test` database seeded with two full companies.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import DataError, IntegrityError, ProgrammingError

from tests.support.database import TestDatabase, sync_engine
from tests.support.rls import PERMISSION_DENIED, RLS_VIOLATION, attempt, count, use_context
from tests.support.seed import SeededCompany, seed_company, seed_platform_admin

pytestmark = pytest.mark.integration


@dataclass
class World:
    acme: SeededCompany
    beta: SeededCompany
    platform_admin_sub: uuid.UUID
    tenant_tables: list[str]


@pytest.fixture(scope="module")
def superuser(test_database: TestDatabase) -> Iterator[Engine]:
    engine = sync_engine(test_database.superuser_url)
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def world(superuser: Engine) -> World:
    with superuser.begin() as conn:
        acme, beta = seed_company(conn, "acme"), seed_company(conn, "beta")
        admin = seed_platform_admin(conn)
        conn.execute(  # one platform-level event (no company)
            text(
                "INSERT INTO accesshub.audit_events (company_id, actor_type, action, outcome, request_id)"
                " VALUES (NULL, 'system', 'platform.seeded', 'success', gen_random_uuid())"
            )
        )
        tables = conn.execute(
            text(
                "SELECT table_name FROM information_schema.columns WHERE table_schema = 'accesshub'"
                " AND column_name = 'company_id' ORDER BY table_name"
            )
        ).scalars()
        return World(acme, beta, admin, list(tables))


@pytest.fixture(scope="module")
def app_engine(test_database: TestDatabase) -> Iterator[Engine]:
    engine = sync_engine(test_database.app_settings.database_url())
    yield engine
    engine.dispose()


@pytest.fixture
def conn(app_engine: Engine) -> Iterator[Connection]:
    with app_engine.connect() as connection:  # one transaction; rolled back at the end
        yield connection


# ------------------------------------------------------------------ reading


def test_the_seed_really_contains_both_companies(superuser, world) -> None:
    with superuser.connect() as su:
        for table in world.tenant_tables:
            for company in (world.acme, world.beta):
                # Table names come from the Postgres catalog, never from user input.
                query = f"SELECT count(*) FROM accesshub.{table} WHERE company_id = :c"  # noqa: S608
                assert count(su, query, {"c": company.id}) > 0, f"seed must put {table} rows in every company"


def test_without_tenant_context_every_table_looks_empty(conn, world) -> None:
    for table in [*world.tenant_tables, "companies"]:
        assert count(conn, f"SELECT count(*) FROM accesshub.{table}") == 0, table  # noqa: S608


def test_company_context_shows_only_that_companys_rows(conn, world) -> None:
    use_context(conn, company=world.acme.id)

    for table in world.tenant_tables:
        own = count(conn, f"SELECT count(*) FROM accesshub.{table}")  # noqa: S608
        foreign_query = f"SELECT count(*) FROM accesshub.{table} WHERE company_id <> :c"  # noqa: S608
        foreign = count(conn, foreign_query, {"c": world.acme.id})
        assert own > 0 and foreign == 0, table
    assert conn.execute(text("SELECT id FROM accesshub.companies")).scalars().all() == [world.acme.id]


def test_other_companys_rows_cannot_be_read_even_by_exact_id(conn, world) -> None:
    use_context(conn, company=world.acme.id)

    for employee_id in world.beta.all_employee_ids:
        assert count(conn, "SELECT count(*) FROM accesshub.employees WHERE id = :i", {"i": employee_id}) == 0
    for department_id in world.beta.departments.values():
        assert (
            count(conn, "SELECT count(*) FROM accesshub.departments WHERE id = :i", {"i": department_id}) == 0
        )
    assert count(conn, "SELECT count(*) FROM accesshub.companies WHERE id = :i", {"i": world.beta.id}) == 0


# ------------------------------------------------------------------ writing


def test_cannot_create_rows_inside_another_company(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    beta, victim = world.beta.id, world.beta.employees["employee"].id
    attacks = {
        "department": "INSERT INTO accesshub.departments (company_id, name) VALUES (:beta, 'Injected')",
        "employee": "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name)"
        " VALUES (:beta, gen_random_uuid(), 'mole@beta.test', 'Mole', 'Agent')",
        "admin role for a Beta employee": "INSERT INTO accesshub.employee_roles"
        " (company_id, employee_id, role, granted_by_sub) VALUES (:beta, :victim, 'company_admin', gen_random_uuid())",
        "forged audit event": "INSERT INTO accesshub.audit_events (company_id, actor_type, action, outcome,"
        " request_id) VALUES (:beta, 'system', 'evil.event', 'success', gen_random_uuid())",
    }
    for name, statement in attacks.items():
        outcome = attempt(conn, statement, {"beta": beta, "victim": victim})
        assert isinstance(outcome, ProgrammingError) and RLS_VIOLATION in str(outcome), name


def test_cannot_change_or_delete_another_companys_rows(conn, superuser, world) -> None:
    use_context(conn, company=world.acme.id)
    beta = world.beta
    attacks = [
        ("UPDATE accesshub.departments SET name = 'Pwned' WHERE company_id = :c", {"c": beta.id}),
        ("UPDATE accesshub.employees SET first_name = 'Pwned' WHERE company_id = :c", {"c": beta.id}),
        (
            "UPDATE accesshub.employees SET status = 'suspended' WHERE id = :i",
            {"i": beta.employees["employee"].id},
        ),
        ("UPDATE accesshub.companies SET name = 'Pwned' WHERE id = :c", {"c": beta.id}),
        ("DELETE FROM accesshub.departments WHERE company_id = :c", {"c": beta.id}),
        ("DELETE FROM accesshub.employee_roles WHERE company_id = :c", {"c": beta.id}),
    ]
    for statement, params in attacks:
        assert attempt(conn, statement, params) == 0, statement  # silently matches zero rows

    with superuser.connect() as su:
        assert count(su, "SELECT count(*) FROM accesshub.employees WHERE first_name = 'Pwned'") == 0
        assert (
            count(su, "SELECT count(*) FROM accesshub.employee_roles WHERE company_id = :c", {"c": beta.id})
            == 3
        )


def test_cannot_move_own_rows_into_another_company(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    params = {
        "beta": world.beta.id,
        "d": world.acme.departments["finance"],
        "e": world.acme.employees["employee"].id,
    }

    moved_department = attempt(
        conn, "UPDATE accesshub.departments SET company_id = :beta WHERE id = :d", params
    )
    moved_employee = attempt(conn, "UPDATE accesshub.employees SET company_id = :beta WHERE id = :e", params)

    assert isinstance(moved_department, ProgrammingError) and RLS_VIOLATION in str(moved_department)
    assert isinstance(moved_employee, ProgrammingError) and PERMISSION_DENIED in str(moved_employee)


def test_rows_can_never_reference_another_companys_rows(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    params = {
        "acme": world.acme.id,
        "beta_dept": world.beta.departments["finance"],
        "beta_emp": world.beta.employees["employee"].id,
    }

    wrong_department = attempt(
        conn,
        "INSERT INTO accesshub.employees (company_id, keycloak_user_id, email, first_name, last_name, department_id)"
        " VALUES (:acme, gen_random_uuid(), 'x@acme.test', 'X', 'Y', :beta_dept)",
        params,
    )
    wrong_employee = attempt(
        conn,
        "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
        " VALUES (:acme, :beta_emp, 'hr_manager', gen_random_uuid())",
        params,
    )

    assert isinstance(wrong_department, IntegrityError)  # composite foreign key
    assert isinstance(wrong_employee, IntegrityError)


def test_identity_columns_cannot_be_changed_by_the_api_role(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    params = {"e": world.acme.employees["employee"].id, "c": world.acme.id}
    attacks = [
        "UPDATE accesshub.employees SET keycloak_user_id = gen_random_uuid() WHERE id = :e",  # identity hijack
        "UPDATE accesshub.employees SET email = 'new@acme.test' WHERE id = :e",
        "UPDATE accesshub.companies SET keycloak_org_id = gen_random_uuid() WHERE id = :c",
        "UPDATE accesshub.companies SET slug = 'renamed' WHERE id = :c",
    ]
    for statement in attacks:
        outcome = attempt(conn, statement, params)
        assert isinstance(outcome, ProgrammingError) and PERMISSION_DENIED in str(outcome), statement


# ------------------------------------------------------------------ identity lookup and platform admins


def test_identity_lookup_reveals_only_your_own_employee_row(conn, world) -> None:
    me = world.acme.employees["employee"]
    use_context(conn, sub=me.keycloak_user_id)  # authenticated, company not yet known

    assert conn.execute(text("SELECT id FROM accesshub.employees")).scalars().all() == [me.id]
    assert count(conn, "SELECT count(*) FROM accesshub.departments") == 0
    assert attempt(conn, "UPDATE accesshub.employees SET first_name = 'x' WHERE id = :i", {"i": me.id}) == 0


def test_platform_admin_sees_companies_but_no_company_data(conn, world) -> None:
    use_context(conn, sub=world.platform_admin_sub)

    companies = set(conn.execute(text("SELECT id FROM accesshub.companies")).scalars())
    assert {world.acme.id, world.beta.id} <= companies
    assert count(conn, "SELECT count(*) FROM accesshub.employees") == 0
    assert count(conn, "SELECT count(*) FROM accesshub.departments") == 0
    # Platform-level events only: not a single event belonging to any company.
    assert count(conn, "SELECT count(*) FROM accesshub.audit_events WHERE company_id IS NOT NULL") == 0
    actions = conn.execute(text("SELECT action FROM accesshub.audit_events")).scalars().all()
    assert "platform.seeded" in actions


def test_only_platform_admins_can_create_companies(conn, world) -> None:
    statement = (
        "INSERT INTO accesshub.companies (name, slug, keycloak_org_id) VALUES ('X', :s, gen_random_uuid())"
    )

    use_context(conn, sub=world.acme.employees["company_admin"].keycloak_user_id)
    as_employee = attempt(conn, statement, {"s": f"x-{uuid.uuid4().hex[:6]}"})
    use_context(conn, sub=world.platform_admin_sub)
    as_platform_admin = attempt(conn, statement, {"s": f"y-{uuid.uuid4().hex[:6]}"})

    assert isinstance(as_employee, ProgrammingError) and RLS_VIOLATION in str(as_employee)
    assert as_platform_admin == 1


def test_platform_admin_list_cannot_be_enumerated(conn, world) -> None:
    use_context(conn, sub=uuid.uuid4())
    assert count(conn, "SELECT count(*) FROM accesshub.platform_admins") == 0

    use_context(conn, sub=world.platform_admin_sub)
    assert count(conn, "SELECT count(*) FROM accesshub.platform_admins") == 1  # only yourself


# ------------------------------------------------------------------ audit log protection


def test_audit_log_is_append_only_for_the_api_role(conn, world) -> None:
    use_context(conn, company=world.acme.id)
    for statement in (
        "UPDATE accesshub.audit_events SET action = 'covered.up'",
        "DELETE FROM accesshub.audit_events",
        "TRUNCATE accesshub.audit_events",
        "INSERT INTO accesshub.audit_events (occurred_at, company_id, actor_type, action, outcome, request_id)"
        " VALUES ('2000-01-01', :c, 'system', 'back.dated', 'success', gen_random_uuid())",
    ):
        outcome = attempt(conn, statement, {"c": world.acme.id})
        assert isinstance(outcome, ProgrammingError) and PERMISSION_DENIED in str(outcome), statement

    normal = attempt(
        conn,
        "INSERT INTO accesshub.audit_events (company_id, actor_type, action, outcome, request_id)"
        " VALUES (:c, 'system', 'normal.event', 'success', gen_random_uuid())",
        {"c": world.acme.id},
    )
    assert normal == 1


def test_audit_log_cannot_be_changed_by_the_table_owner(test_database, superuser, world) -> None:
    engine = sync_engine(test_database.owner_url)
    try:
        with engine.connect() as owner:
            use_context(owner, company=world.acme.id)
            # Layer 1: RLS is FORCEd on the owner and no policy allows UPDATE/DELETE -> zero rows.
            assert attempt(owner, "UPDATE accesshub.audit_events SET action = 'covered.up'") == 0
            assert attempt(owner, "DELETE FROM accesshub.audit_events") == 0
            # Layer 2: TRUNCATE ignores RLS, but the statement trigger stops it.
            truncate = attempt(owner, "TRUNCATE accesshub.audit_events")
            assert isinstance(truncate, ProgrammingError) and "append-only" in str(truncate)
    finally:
        engine.dispose()

    with superuser.connect() as su:
        assert count(su, "SELECT count(*) FROM accesshub.audit_events WHERE action = 'covered.up'") == 0


def test_append_only_trigger_stops_even_a_role_that_bypasses_rls(superuser, world) -> None:
    # The superuser ignores RLS entirely, so this exercises the trigger on its own.
    with superuser.connect() as su:
        for statement in (
            "UPDATE accesshub.audit_events SET action = 'covered.up'",
            "DELETE FROM accesshub.audit_events",
            "TRUNCATE accesshub.audit_events",
        ):
            outcome = attempt(su, statement)
            assert isinstance(outcome, ProgrammingError) and "append-only" in str(outcome), statement


# ------------------------------------------------------------------ the API role cannot weaken security


def test_api_role_cannot_switch_off_or_rewrite_security(conn) -> None:
    for statement in (
        "ALTER TABLE accesshub.employees DISABLE ROW LEVEL SECURITY",
        "ALTER TABLE accesshub.employees NO FORCE ROW LEVEL SECURITY",
        "CREATE POLICY open_door ON accesshub.employees USING (true)",
        "DROP POLICY employees_read ON accesshub.employees",
        "ALTER TABLE accesshub.audit_events DISABLE TRIGGER ALL",
        "SET ROLE accesshub_owner",
    ):
        outcome = attempt(conn, statement)
        assert isinstance(outcome, ProgrammingError), statement


def test_malformed_tenant_context_fails_closed(conn) -> None:
    conn.execute(text("SELECT set_config('app.company_id', 'not-a-uuid', true)"))

    outcome = attempt(conn, "SELECT count(*) FROM accesshub.employees")

    assert isinstance(outcome, DataError)  # an error, never "all rows"
