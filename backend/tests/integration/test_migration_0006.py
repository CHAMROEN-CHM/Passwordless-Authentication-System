"""Migration 0006 (Phase 5.1): the role `hr_app_user` is allowed, and nothing else changes.

Runs against the TEST database only (`accesshub_test`, rebuilt for every test session). Every test leaves the
database at the head revision again, even when it fails. Since Phase 6 the way down passes 0007 (and since
Phase 7, 0008), whose downgrades refuse while privileged access requests exist: they are stashed for each test
and put back afterwards.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from tests.support.database import BACKEND_DIR, sync_engine
from tests.support.migrations import stashed_access_requests
from tests.support.seed import seed_company

pytestmark = pytest.mark.integration

HEAD = "0008_access_request_permissions"  # the newest revision (Phase 7)
TESTED = "0006_hr_app_access_role"  # the revision this file is about
PREVIOUS = "0005_employee_activation_rules"
CONSTRAINT_SQL = text(
    "SELECT pg_get_constraintdef(oid) FROM pg_constraint"
    " WHERE conrelid = 'accesshub.employee_roles'::regclass AND conname = 'employee_roles_role_check'"
)


def _alembic(test_database, action: str, revision: str) -> None:
    """Run one Alembic command as the schema owner, in ONE transaction (like the real migration run)."""
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    engine = sync_engine(test_database.owner_url)
    try:
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            config.attributes["app_role"] = test_database.app_settings.db_app_user
            getattr(command, action)(config, revision)
    finally:
        engine.dispose()


def _version(superuser_engine) -> str:
    with superuser_engine.connect() as su:
        return su.execute(text("SELECT version_num FROM accesshub.alembic_version")).scalar_one()


def _constraint(superuser_engine) -> str:
    with superuser_engine.connect() as su:
        return su.execute(CONSTRAINT_SQL).scalar_one()


def _snapshot(superuser_engine) -> dict[str, object]:
    """Everything 0006 must NOT change: rows, privileges, policies, triggers and the other constraints."""
    queries = {
        "roles": "SELECT employee_id, role, granted_by_sub, granted_at FROM accesshub.employee_roles"
        " ORDER BY employee_id, role",
        "privileges": "SELECT grantee, privilege_type, column_name FROM information_schema.column_privileges"
        " WHERE table_schema = 'accesshub' AND table_name = 'employee_roles' ORDER BY 1, 2, 3",
        "policies": "SELECT policyname, cmd, qual, with_check FROM pg_policies"
        " WHERE schemaname = 'accesshub' AND tablename = 'employee_roles' ORDER BY 1",
        "triggers": "SELECT tgname FROM pg_trigger WHERE tgrelid = 'accesshub.employee_roles'::regclass"
        " ORDER BY 1",
        "other_constraints": "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint"
        " WHERE conrelid = 'accesshub.employee_roles'::regclass AND conname <> 'employee_roles_role_check'"
        " ORDER BY 1",
        "rls": "SELECT relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE oid = 'accesshub.employee_roles'::regclass",
    }
    with superuser_engine.connect() as su:
        return {name: [tuple(row) for row in su.execute(text(sql))] for name, sql in queries.items()}


@pytest.fixture
def at_head(test_database, superuser_engine) -> Iterator[None]:
    assert _version(superuser_engine) == HEAD
    with stashed_access_requests(superuser_engine):  # 0007's downgrade needs an empty table
        try:
            yield
        finally:  # never leave the shared test database at another revision
            with superuser_engine.begin() as su:
                su.execute(text("DELETE FROM accesshub.employee_roles WHERE role = 'hr_app_user'"))
            if _version(superuser_engine) != HEAD:
                _alembic(test_database, "upgrade", HEAD)


def _insert_role(superuser_engine, company, person: str, role: str) -> None:
    with superuser_engine.begin() as su:
        su.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, :r, :by)"
            ),
            {"c": company.id, "e": company.employees[person].id, "r": role, "by": uuid.uuid4()},
        )


def test_head_allows_exactly_the_four_roles(superuser_engine, at_head) -> None:
    definition = _constraint(superuser_engine)

    for role in ("company_admin", "hr_manager", "it_admin", "hr_app_user"):
        assert f"'{role}'" in definition
    assert definition.count("'") == 8  # four quoted names, nothing else allowed


def test_hr_app_user_can_be_stored_and_unknown_roles_still_cannot(superuser_engine, at_head) -> None:
    with superuser_engine.begin() as conn:
        company = seed_company(conn, "mig6a")

    _insert_role(superuser_engine, company, "employee", "hr_app_user")
    with pytest.raises(IntegrityError) as refused:
        _insert_role(superuser_engine, company, "employee", "finance_app_user")
    assert isinstance(refused.value.orig, psycopg.errors.CheckViolation)


def test_downgrade_refuses_while_an_hr_app_user_row_exists_and_deletes_nothing(
    test_database, superuser_engine, at_head
) -> None:
    with superuser_engine.begin() as conn:
        company = seed_company(conn, "mig6b")
        # The seed's privileged access request would stop 0007's downgrade before 0006 is even reached.
        conn.execute(
            text("DELETE FROM accesshub.privileged_access_requests WHERE company_id = :c"), {"c": company.id}
        )
    _insert_role(superuser_engine, company, "employee", "hr_app_user")
    before = _snapshot(superuser_engine)

    with pytest.raises(IntegrityError) as refused:
        _alembic(test_database, "downgrade", PREVIOUS)

    assert isinstance(refused.value.orig, psycopg.errors.CheckViolation)
    assert _version(superuser_engine) == HEAD  # the whole migration transaction was rolled back
    assert "'hr_app_user'" in _constraint(superuser_engine)
    assert _snapshot(superuser_engine) == before  # the row is still there; nothing else moved


def test_upgrade_and_downgrade_change_only_the_role_check(test_database, superuser_engine, at_head) -> None:
    with superuser_engine.begin() as su:
        su.execute(text("DELETE FROM accesshub.employee_roles WHERE role = 'hr_app_user'"))
    at_head_state = _snapshot(superuser_engine)

    _alembic(test_database, "downgrade", PREVIOUS)
    assert _version(superuser_engine) == PREVIOUS
    assert "'hr_app_user'" not in _constraint(superuser_engine)
    assert _snapshot(superuser_engine) == at_head_state

    _alembic(test_database, "upgrade", TESTED)
    assert _version(superuser_engine) == TESTED
    assert "'hr_app_user'" in _constraint(superuser_engine)
    assert _snapshot(superuser_engine) == at_head_state
