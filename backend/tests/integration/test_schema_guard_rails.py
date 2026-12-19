"""Layer 4 guard rails: the schema itself is checked, so a future table cannot quietly skip RLS."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, inspect, text

from app.db.models import Base
from tests.support.database import TestDatabase, sync_engine

pytestmark = pytest.mark.integration

APP_ROLE = "accesshub_app"
TABLE_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")

# Exactly what the runtime role may do (table-level). Column-level UPDATE grants are checked below.
EXPECTED_TABLE_PRIVILEGES = {
    "companies": {"SELECT", "INSERT"},
    "platform_admins": {"SELECT"},
    "departments": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "employees": {"SELECT"},  # INSERT per column only (migration 0005): see EXPECTED_INSERTABLE_COLUMNS
    "employee_roles": {"SELECT", "INSERT", "DELETE"},
    "audit_events": {"SELECT"},
    "invitations": {"SELECT"},
    "known_passkeys": {"SELECT"},
    "rate_limit_hits": {"SELECT", "DELETE"},  # no tenant data; rows leave once outside the window
    # Phase 6 (migration 0007): INSERT and UPDATE per column only, never DELETE (the history stays).
    "privileged_access_requests": {"SELECT"},
}
EXPECTED_UPDATABLE_COLUMNS = {
    "companies": {"name", "status", "updated_at"},
    # Not activated_at (migration 0005): the activation trigger writes it from the database clock.
    "employees": {
        "first_name",
        "last_name",
        "job_title",
        "department_id",
        "status",
        "updated_at",
        "offboarded_at",
    },
    # Only the status: the trigger writes redeemed_at / completed_at / closed_at from the database clock.
    "invitations": {"status"},
    "known_passkeys": {"label", "removed_at"},
    # The trigger writes decided_at / expires_at / closed_at from the database clock; the API may not.
    "privileged_access_requests": {"status", "decided_by_employee_id", "closed_by_employee_id", "close_reason"},
}
# Tables where INSERT is granted per column (values the database must generate are left out).
EXPECTED_INSERTABLE_COLUMNS = {
    "audit_events": {
        "company_id",
        "actor_type",
        "actor_id",
        "actor_sub",
        "action",
        "target_type",
        "target_id",
        "outcome",
        "reason",
        "request_id",
        "ip_address",
        "user_agent",
        "details",
    },
    "invitations": {
        "id",
        "company_id",
        "employee_id",
        "token_hash",
        "sent_to_email",
        "purpose",
        "created_by_sub",
        "expires_at",
    },
    "known_passkeys": {"company_id", "employee_id", "credential_id", "label"},
    "rate_limit_hits": {"bucket"},  # hit_at is always the database clock
    # Only what the requester chooses: id, status, requested_at and every outcome come from the database.
    # Phase 7 (migration 0008, ADR-0017): `permissions` - insert only, never UPDATE (it can never change).
    "privileged_access_requests": {"company_id", "employee_id", "role", "duration_minutes", "reason", "permissions"},
    # A new employee can never START active, activated or offboarded: status, activated_at, offboarded_at,
    # created_at and updated_at come from the database defaults (migration 0005).
    "employees": {
        "id",
        "company_id",
        "keycloak_user_id",
        "email",
        "first_name",
        "last_name",
        "job_title",
        "department_id",
    },
}


@pytest.fixture(scope="module")
def superuser(test_database: TestDatabase) -> Iterator[Engine]:
    engine = sync_engine(test_database.superuser_url)
    yield engine
    engine.dispose()


def _tables(su) -> list[str]:
    return list(
        su.execute(
            text(
                "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
                " WHERE n.nspname = 'accesshub' AND c.relkind = 'r' AND c.relname <> 'alembic_version'"
                " ORDER BY 1"
            )
        ).scalars()
    )


def test_every_tenant_table_has_forced_rls_and_a_policy(superuser) -> None:
    with superuser.connect() as su:
        rows = su.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,"
                "       (SELECT count(*) FROM pg_policies p"
                "         WHERE p.schemaname = 'accesshub' AND p.tablename = c.relname)"
                "  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
                " WHERE n.nspname = 'accesshub' AND c.relkind = 'r'"
                "   AND (c.relname = 'companies' OR EXISTS (SELECT 1 FROM pg_attribute a"
                "        WHERE a.attrelid = c.oid AND a.attname = 'company_id' AND NOT a.attisdropped))"
            )
        ).all()

    assert {r[0] for r in rows} >= {
        "companies",
        "departments",
        "employees",
        "employee_roles",
        "audit_events",
        "invitations",
        "known_passkeys",
        "privileged_access_requests",
    }
    for table, enabled, forced, policies in rows:
        assert enabled and forced and policies > 0, (
            f"{table}: RLS enabled={enabled} forced={forced} policies={policies}"
        )


def test_every_table_has_rls_enabled(superuser) -> None:
    with superuser.connect() as su:
        for table in _tables(su):
            enabled = su.execute(
                text("SELECT relrowsecurity FROM pg_class WHERE oid = CAST(:t AS regclass)"),
                {"t": f"accesshub.{table}"},
            ).scalar_one()
            assert enabled, f"{table} has no row-level security"


def test_runtime_role_privileges_are_exactly_as_designed(superuser) -> None:
    with superuser.connect() as su:
        tables = _tables(su)
        assert set(tables) == set(EXPECTED_TABLE_PRIVILEGES), (
            "a table was added: decide its grants explicitly"
        )
        for table in tables:
            granted = {
                privilege
                for privilege in TABLE_PRIVILEGES
                if su.execute(
                    text("SELECT has_table_privilege(:r, :t, :p)"),
                    {"r": APP_ROLE, "t": f"accesshub.{table}", "p": privilege},
                ).scalar_one()
            }
            assert granted == EXPECTED_TABLE_PRIVILEGES[table], table

        for privilege, expectations in (
            ("UPDATE", EXPECTED_UPDATABLE_COLUMNS),
            ("INSERT", EXPECTED_INSERTABLE_COLUMNS),
        ):
            for table, expected in expectations.items():
                columns = [c["name"] for c in inspect(su).get_columns(table, schema="accesshub")]
                allowed = {
                    column
                    for column in columns
                    if su.execute(
                        text("SELECT has_column_privilege(:r, :t, :c, :p)"),
                        {"r": APP_ROLE, "t": f"accesshub.{table}", "c": column, "p": privilege},
                    ).scalar_one()
                }
                assert allowed == expected, f"{privilege} columns of {table}"


def test_orm_models_match_the_real_tables(superuser) -> None:
    with superuser.connect() as su:
        inspector = inspect(su)
        for table in Base.metadata.sorted_tables:
            actual = {c["name"] for c in inspector.get_columns(table.name, schema="accesshub")}
            assert {c.name for c in table.columns} == actual, table.name
