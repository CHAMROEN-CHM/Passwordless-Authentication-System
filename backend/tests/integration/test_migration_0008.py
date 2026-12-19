"""Migration 0008 (Phase 7, ADR-0017): what the DATABASE itself guarantees about fine-grained permission grants.

Raw SQL, no FastAPI code, in the style of test_migration_0007.py: as the real runtime role `accesshub_app` inside
one company's context, and as the superuser - who ignores row-level security and every grant - to show the
trigger and the constraints hold for every role. Runs against `accesshub_test` only; every test leaves it at the
head revision, and every permission grant a test commits is deleted again by that test.
"""

from __future__ import annotations

import itertools
import re
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError

from app.authz.permissions import (
    COMPANION_PERMISSIONS,
    ELEVATABLE_PERMISSIONS,
    PERMISSION_FAMILIES,
    Permission,
    PermissionRequestError,
    Role,
    final_permission_grant,
)
from tests.support.database import BACKEND_DIR, TestDatabase, sync_engine
from tests.support.rls import PERMISSION_DENIED, RLS_VIOLATION, attempt, count, use_context
from tests.support.seed import SeededCompany, seed_access_request, seed_company

pytestmark = pytest.mark.integration

HEAD = "0008_access_request_permissions"
PREVIOUS = "0007_privileged_access_requests"
TABLE = "accesshub.privileged_access_requests"
HELPER = "accesshub.text_array_has_no_duplicates(text[])"
RULES = "accesshub.enforce_privileged_access_rules()"
APP_ROLE = "accesshub_app"
OWNER_ROLE = "accesshub_owner"
REASON = "Onboarding two new hires"

XOR = "privileged_access_requests_role_xor_permissions"
SHAPE = "privileged_access_requests_permissions_shape"
ONE_FAMILY = "privileged_access_requests_permissions_one_family"
COMPANIONS = "privileged_access_requests_permissions_companions"
NEW_CHECKS = (XOR, SHAPE, ONE_FAMILY, COMPANIONS)

ALICE = ["employee:create", "employee:invite", "employee:read"]  # ADR-0017's scenario, companion included
HR_ONLY = sorted(p.value for p in PERMISSION_FAMILIES[Role.HR_MANAGER] - PERMISSION_FAMILIES[Role.IT_ADMIN])
IT_ONLY = sorted(p.value for p in PERMISSION_FAMILIES[Role.IT_ADMIN] - PERMISSION_FAMILIES[Role.HR_MANAGER])
NEEDS_READ = sorted(p.value for p in COMPANION_PERMISSIONS)
NOT_TEMPORARY = sorted(p.value for p in Permission if p not in ELEVATABLE_PERMISSIONS)

INSERT_PERMISSIONS = (
    f"INSERT INTO {TABLE} (company_id, employee_id, permissions, duration_minutes, reason)"  # noqa: S608
    " VALUES (:c, :e, CAST(:p AS text[]), :m, :why)"
)

# The trigger function body exactly as migration 0007 wrote it (read from that file, not from 0008).
_0007_SOURCE = (BACKEND_DIR / "alembic" / "versions" / "0007_privileged_access_requests.py").read_text(
    encoding="utf-8"
)
BODY_0007 = re.search(
    r"enforce_privileged_access_rules\(\) RETURNS trigger\n    LANGUAGE plpgsql\n    AS \$\$(.*?)\$\$;",
    _0007_SOURCE,
    re.S,
).group(1)


# ------------------------------------------------------------------ fixtures and helpers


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
        return seed_company(conn, f"pam7{uuid.uuid4().hex[:6]}")


@pytest.fixture(scope="module")
def other(superuser: Engine) -> SeededCompany:
    with superuser.begin() as conn:
        return seed_company(conn, f"pam7x{uuid.uuid4().hex[:6]}")


@pytest.fixture
def app(app_engine: Engine, co: SeededCompany) -> Iterator[Connection]:
    """The runtime role inside `co`'s tenant context; one transaction, rolled back at the end."""
    with app_engine.connect() as connection:
        use_context(connection, company=co.id)
        yield connection


def _id(company: SeededCompany, person: str) -> uuid.UUID:
    return company.employees[person].id


def ask(conn: Connection, company: SeededCompany, person: str, permissions=ALICE, minutes: int = 60):
    """INSERT exactly the columns the runtime role may supply for a permission request."""
    return conn.execute(
        text(INSERT_PERMISSIONS + " RETURNING id"),
        {"c": company.id, "e": _id(company, person), "p": permissions, "m": minutes, "why": REASON},
    ).scalar_one()


def ask_role(
    conn: Connection, company: SeededCompany, person: str, role: str = "it_admin", minutes: int = 60
):
    return conn.execute(
        text(
            f"INSERT INTO {TABLE} (company_id, employee_id, role, duration_minutes, reason)"  # noqa: S608
            " VALUES (:c, :e, :r, :m, :why) RETURNING id"
        ),
        {"c": company.id, "e": _id(company, person), "r": role, "m": minutes, "why": REASON},
    ).scalar_one()


def try_row(conn: Connection, company: SeededCompany, person: str, role_sql: str, permissions_sql: str):
    """One INSERT inside a savepoint (rolled back). `role_sql` / `permissions_sql` are literals from this file."""
    return attempt(
        conn,
        f"INSERT INTO {TABLE} (company_id, employee_id, role, permissions, duration_minutes, reason)"  # noqa: S608
        f" VALUES (:c, :e, {role_sql}, {permissions_sql}, 60, :why)",
        {"c": company.id, "e": _id(company, person), "why": REASON},
    )


def seed_permission_request(
    su: Connection, company: SeededCompany, person: str, permissions=ALICE
) -> uuid.UUID:
    """As the superuser (no tenant context needed): a PENDING permission request."""
    return su.execute(
        text(INSERT_PERMISSIONS + " RETURNING id"),
        {"c": company.id, "e": _id(company, person), "p": permissions, "m": 60, "why": REASON},
    ).scalar_one()


def delete_rows(superuser: Engine, *request_ids: uuid.UUID) -> None:
    """Test clean-up only (the runtime role can never DELETE): keeps later downgrade tests possible."""
    with superuser.begin() as su:
        su.execute(text(f"DELETE FROM {TABLE} WHERE id = ANY(:ids)"), {"ids": list(request_ids)})  # noqa: S608


def row(conn: Connection, request_id) -> dict:
    return dict(
        conn.execute(
            text(f"SELECT *, now() AS db_now, expires_at - decided_at AS window FROM {TABLE} WHERE id = :i"),  # noqa: S608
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


def check_violated(outcome) -> str | None:
    """The CHECK constraint that refused the row - or None if the row was not refused by a CHECK."""
    if isinstance(outcome, IntegrityError) and isinstance(outcome.orig, psycopg.errors.CheckViolation):
        return outcome.orig.diag.constraint_name
    return None


def python_accepts(permissions: list[str]) -> bool:
    """What the Phase 7 Python rules (Stage 7.3) accept as a STORED grant: valid, and companions included."""
    try:
        return final_permission_grant(permissions) == frozenset(Permission(p) for p in permissions)
    except PermissionRequestError:
        return False


def _words(sql: str) -> str:
    return " ".join(sql.split())


# ------------------------------------------------------------------ structure


def test_head_is_0008_with_a_nullable_role_and_a_nullable_permission_array(superuser) -> None:
    with superuser.connect() as su:
        assert su.execute(text("SELECT version_num FROM accesshub.alembic_version")).scalar_one() == HEAD
        columns = {
            r.column_name: (r.data_type, r.udt_name, r.is_nullable, r.column_default)
            for r in su.execute(
                text(
                    "SELECT column_name, data_type, udt_name, is_nullable, column_default"
                    " FROM information_schema.columns"
                    " WHERE table_schema = 'accesshub' AND table_name = 'privileged_access_requests'"
                    "   AND column_name IN ('role', 'permissions')"
                )
            )
        }
        constraints = dict(
            su.execute(
                text(
                    "SELECT conname, convalidated FROM pg_constraint WHERE conrelid = to_regclass(:t) AND contype = 'c'"
                ),
                {"t": TABLE},
            ).all()
        )
        rls = su.execute(
            text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = to_regclass(:t)"),
            {"t": TABLE},
        ).one()
        policies = su.execute(
            text(
                "SELECT policyname, cmd FROM pg_policies"
                " WHERE schemaname = 'accesshub' AND tablename = 'privileged_access_requests'"
            )
        ).all()
        triggers = su.execute(
            text("SELECT tgname FROM pg_trigger WHERE tgrelid = to_regclass(:t) AND NOT tgisinternal"),
            {"t": TABLE},
        ).scalars()
        roles_check = su.execute(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint"
                " WHERE conrelid = to_regclass(:t) AND conname = 'privileged_access_requests_role_check'"
            ),
            {"t": TABLE},
        ).scalar_one()

    assert columns == {"role": ("text", "text", "YES", None), "permissions": ("ARRAY", "_text", "YES", None)}
    for name in NEW_CHECKS:
        assert constraints[name] is True, name  # present, and every existing row was checked against it
    # The Phase 6 role list is untouched: still only the two roles, never company_admin.
    assert "'hr_manager'" in roles_check and "'it_admin'" in roles_check and roles_check.count("'") == 4
    assert tuple(rls) == (True, True)
    assert [tuple(p) for p in policies] == [("privileged_access_requests_tenant", "ALL")]
    assert list(triggers) == ["privileged_access_requests_status_rules"]


def test_the_trigger_function_only_gains_permissions_as_a_column_that_never_changes(superuser) -> None:
    with superuser.connect() as su:
        body = su.execute(
            text("SELECT prosrc FROM pg_proc WHERE oid = to_regprocedure(:f)"), {"f": RULES}
        ).scalar_one()

    before = _words(BODY_0007)
    for old in ("NEW.role, NEW.duration_minutes", "OLD.role, OLD.duration_minutes"):
        assert before.count(old) == 1, old
    expected = before.replace(
        "NEW.role, NEW.duration_minutes", "NEW.role, NEW.permissions, NEW.duration_minutes"
    )
    expected = expected.replace(
        "OLD.role, OLD.duration_minutes", "OLD.role, OLD.permissions, OLD.duration_minutes"
    )
    assert _words(body) == expected  # every other line of 0007's body is exactly as it was


def test_the_duplicate_helper_is_immutable_strict_invoker_and_only_for_owner_and_runtime_role(
    superuser, app
) -> None:
    with superuser.connect() as su:
        properties = su.execute(
            text(
                "SELECT provolatile, proisstrict, prosecdef, proparallel, proconfig, pg_get_userbyid(proowner)"
                " FROM pg_proc WHERE oid = to_regprocedure(:f)"
            ),
            {"f": HELPER},
        ).one()
        grantees = su.execute(
            text(
                "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END, a.privilege_type"
                " FROM pg_proc p, aclexplode(p.proacl) a WHERE p.oid = to_regprocedure(:f) ORDER BY 1"
            ),
            {"f": HELPER},
        ).all()

    assert tuple(properties) == ("i", True, False, "s", ["search_path=pg_catalog"], OWNER_ROLE)
    assert [tuple(g) for g in grantees] == [(APP_ROLE, "EXECUTE"), (OWNER_ROLE, "EXECUTE")]  # never PUBLIC

    def no_duplicates(value_sql: str):
        return app.execute(text(f"SELECT accesshub.text_array_has_no_duplicates({value_sql})")).scalar_one()

    assert no_duplicates("ARRAY['employee:read', 'role:read']") is True
    assert no_duplicates("ARRAY['employee:read', 'employee:read']") is False
    # count(DISTINCT) skips NULLs, so a NULL entry fails here too: a third guard after array_position() and "<@".
    assert no_duplicates("ARRAY['employee:read', NULL]") is False
    assert no_duplicates("'{}'::text[]") is True  # an empty list is refused by the shape rule instead
    assert no_duplicates("NULL::text[]") is None  # STRICT


def test_the_runtime_role_may_insert_the_list_but_never_update_or_delete_it(superuser) -> None:
    def allowed(su, privilege: str) -> set[str]:
        return set(
            su.execute(
                text(
                    "SELECT column_name FROM information_schema.columns"
                    " WHERE table_schema = 'accesshub' AND table_name = 'privileged_access_requests'"
                    "   AND has_column_privilege(:r, :t, column_name::text, :p)"
                ),
                {"r": APP_ROLE, "t": TABLE, "p": privilege},
            ).scalars()
        )

    with superuser.connect() as su:
        table_level = {
            privilege
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
            if su.execute(
                text("SELECT has_table_privilege(:r, :t, :p)"), {"r": APP_ROLE, "t": TABLE, "p": privilege}
            ).scalar_one()
        }
        insertable, updatable = allowed(su, "INSERT"), allowed(su, "UPDATE")
        runs_trigger_function = su.execute(
            text("SELECT has_function_privilege(:r, :f, 'EXECUTE')"), {"r": APP_ROLE, "f": RULES}
        ).scalar_one()

    assert table_level == {"SELECT"}  # INSERT / UPDATE per column only; never DELETE or TRUNCATE
    assert insertable == {"company_id", "employee_id", "role", "duration_minutes", "reason", "permissions"}
    assert updatable == {
        "status",
        "decided_by_employee_id",
        "closed_by_employee_id",
        "close_reason",
    }  # as in 0007
    assert runs_trigger_function is False


# ------------------------------------------------------------------ valid permission grants


def test_a_valid_hr_permission_grant_is_accepted_and_stored_exactly(app, co) -> None:
    """Alice's request, as the API will insert it. As the runtime role, so it also proves the EXECUTE grant."""
    created = row(app, ask(app, co, "employee", ALICE))

    assert created["role"] is None
    assert created["permissions"] == ALICE  # exactly what was inserted, in the same order
    assert created["status"] == "pending"
    assert created["requested_at"] == created["db_now"]
    for column in ("decided_by_employee_id", "decided_at", "expires_at", "closed_at", "close_reason"):
        assert created[column] is None, column


@pytest.mark.parametrize(
    "permissions",
    [
        ["credential:reset"],  # ADR-0017 Option B: no companion for a reset
        ["employee:suspend", "employee:read"],
        [
            "credential:read",
            "credential:reset",
            "employee:read",
            "employee:suspend",
            "role:read",
        ],  # the whole family
    ],
)
def test_valid_it_permission_grants_are_accepted(app, co, permissions) -> None:
    created = row(app, ask(app, co, "employee", permissions))
    assert (created["role"], created["permissions"]) == (None, permissions)


def test_phase_6_role_requests_still_work_for_the_runtime_role(app, co) -> None:
    """The old API on the new schema: it inserts a role and never mentions `permissions`. Every CHECK runs on
    every insert and update, so this also needs the runtime role's EXECUTE right on the helper."""
    request_id = ask_role(app, co, "employee", "hr_manager", minutes=15)
    assert row(app, request_id)["permissions"] is None

    app.execute(
        text(f"UPDATE {TABLE} SET status = 'approved', decided_by_employee_id = :a WHERE id = :i"),  # noqa: S608
        {"a": _id(co, "company_admin"), "i": request_id},
    )
    app.execute(
        text(
            f"UPDATE {TABLE} SET status = 'revoked', closed_by_employee_id = :a,"  # noqa: S608
            " close_reason = 'administrator' WHERE id = :i"
        ),
        {"a": _id(co, "company_admin"), "i": request_id},
    )
    revoked = row(app, request_id)
    assert (revoked["status"], revoked["role"], revoked["permissions"]) == ("revoked", "hr_manager", None)


# ------------------------------------------------------------------ refused rows (each CHECK names itself)


@pytest.mark.parametrize(
    "role_sql, permissions_sql, constraints",
    [
        pytest.param("'it_admin'", "ARRAY['employee:read']", {XOR}, id="both-role-and-permissions"),
        pytest.param("NULL", "NULL", {XOR}, id="neither"),
        pytest.param("NULL", "'{}'", {SHAPE}, id="empty-array"),
        # A NULL entry is also outside both families ("<@" never matches NULL): both rules refuse it.
        pytest.param("NULL", "ARRAY['employee:read', NULL]", {SHAPE, ONE_FAMILY}, id="null-entry"),
        pytest.param("NULL", "ARRAY[NULL]", {SHAPE, ONE_FAMILY}, id="only-null"),
        pytest.param("NULL", "ARRAY[['employee:read'], ['role:read']]", {SHAPE}, id="two-dimensional"),
        pytest.param("NULL", "ARRAY['employee:read', 'employee:read']", {SHAPE}, id="duplicate"),
        pytest.param(
            "NULL",
            "ARRAY['employee:create', 'employee:read', 'employee:create']",
            {SHAPE},
            id="duplicate-in-list",
        ),
        pytest.param("NULL", "ARRAY['employee:delete']", {ONE_FAMILY}, id="unknown"),
        pytest.param("NULL", "ARRAY['Employee:Read']", {ONE_FAMILY}, id="wrong-case"),
        pytest.param("NULL", "ARRAY[' employee:read']", {ONE_FAMILY}, id="leading-space"),
        pytest.param("NULL", "ARRAY['employee:read ']", {ONE_FAMILY}, id="trailing-space"),
        pytest.param("NULL", "ARRAY['']", {ONE_FAMILY}, id="empty-name"),
        pytest.param("NULL", "ARRAY['employee:*']", {ONE_FAMILY}, id="wildcard"),
        pytest.param("NULL", "ARRAY['hr_manager']", {ONE_FAMILY}, id="role-name-as-permission"),
        pytest.param(
            "NULL",
            "ARRAY['employee:create', 'employee:invite', 'employee:read', 'role:assign']",
            {ONE_FAMILY},
            id="alice-plus-role-assign",
        ),
        pytest.param(
            "NULL", "ARRAY['employee:create', 'employee:invite']", {COMPANIONS}, id="alice-without-read"
        ),
        pytest.param(
            "'company_admin'", "NULL", {"privileged_access_requests_role_check"}, id="phase-6-role-rule"
        ),
    ],
)
def test_malformed_rows_are_refused(app, co, role_sql, permissions_sql, constraints) -> None:
    outcome = try_row(app, co, "employee", role_sql, permissions_sql)
    assert check_violated(outcome) in constraints, outcome


@pytest.mark.parametrize("permission", NOT_TEMPORARY)
def test_a_permission_that_is_never_temporary_is_refused_alone_and_inside_a_valid_list(
    app, co, permission
) -> None:
    alone = try_row(app, co, "employee", "NULL", f"ARRAY['{permission}']")
    inside_hr = try_row(
        app, co, "employee", "NULL", f"ARRAY['employee:create', 'employee:read', '{permission}']"
    )
    inside_it = try_row(app, co, "employee", "NULL", f"ARRAY['credential:reset', '{permission}']")
    assert check_violated(alone) == check_violated(inside_hr) == check_violated(inside_it) == ONE_FAMILY


@pytest.mark.parametrize("hr, it", list(itertools.product(HR_ONLY, IT_ONLY)))
def test_hr_only_and_it_only_permissions_never_share_a_request(app, co, hr, it) -> None:
    # employee:read is in both families and satisfies every companion: only the family rule can refuse this.
    outcome = try_row(app, co, "employee", "NULL", f"ARRAY['{hr}', '{it}', 'employee:read']")
    assert check_violated(outcome) == ONE_FAMILY


@pytest.mark.parametrize("permission", NEEDS_READ)
def test_a_missing_companion_is_refused(app, co, permission) -> None:
    assert check_violated(try_row(app, co, "employee", "NULL", f"ARRAY['{permission}']")) == COMPANIONS
    assert try_row(app, co, "employee", "NULL", f"ARRAY['{permission}', 'employee:read']") == 1


def test_create_and_credential_reset_need_no_companion(app, co) -> None:
    for permission in ("employee:create", "credential:reset"):
        assert try_row(app, co, "employee", "NULL", f"ARRAY['{permission}']") == 1, permission


@pytest.mark.parametrize(
    "constraint, refuses",
    [
        pytest.param(XOR, [("'it_admin'", "ARRAY['employee:read']"), ("NULL", "NULL")], id="xor"),
        pytest.param(
            SHAPE,
            [
                ("NULL", "'{}'"),
                ("NULL", "ARRAY['employee:read', NULL]"),
                ("NULL", "ARRAY[NULL]"),
                ("NULL", "ARRAY[['employee:read'], ['role:read']]"),
                ("NULL", "ARRAY['employee:read', 'employee:read']"),
            ],
            id="shape",
        ),
        pytest.param(
            ONE_FAMILY,
            [
                ("NULL", "ARRAY['employee:delete']"),
                ("NULL", "ARRAY['role:assign']"),
                ("NULL", "ARRAY['employee:create', 'credential:reset']"),
                ("NULL", "ARRAY['employee:read', NULL]"),  # "<@" never matches a NULL entry
            ],
            id="one-family",
        ),
        pytest.param(
            COMPANIONS,
            [
                ("NULL", "ARRAY['employee:update']"),
                ("NULL", "ARRAY['employee:create', 'employee:invite']"),
                ("NULL", "ARRAY['employee:suspend', NULL]"),  # "= ANY" is NULL here: COALESCE makes it false
            ],
            id="companions",
        ),
    ],
)
def test_each_new_check_refuses_its_own_cases_on_its_own(superuser, co, constraint, refuses) -> None:
    """Defence in depth: with the OTHER three new CHECKs removed (in a transaction that is never committed),
    this one alone still refuses every case it is responsible for - and still accepts a valid list."""
    with superuser.connect() as su:
        for other_check in NEW_CHECKS:
            if other_check != constraint:
                su.execute(text(f"ALTER TABLE {TABLE} DROP CONSTRAINT {other_check}"))
        for role_sql, permissions_sql in refuses:
            outcome = try_row(su, co, "employee", role_sql, permissions_sql)
            assert check_violated(outcome) == constraint, (role_sql, permissions_sql, outcome)
        assert (
            try_row(
                su, co, "employee", "NULL", "ARRAY['employee:create', 'employee:invite', 'employee:read']"
            )
            == 1
        )


def test_the_database_accepts_exactly_what_the_python_rules_accept(app, co) -> None:
    """Keeps the SQL lists and the Python rules in step (plan section 5.7): EVERY subset of the 11 temporary
    permissions (2048 lists, the empty one included), plus every other permission alone and inside a valid
    HR and a valid IT list. If ROLE_PERMISSIONS for hr_manager or it_admin changes, this fails until a new
    migration changes the CHECK constraints too."""
    names = sorted(p.value for p in ELEVATABLE_PERMISSIONS)
    candidates = [list(c) for size in range(len(names) + 1) for c in itertools.combinations(names, size)]
    candidates += [[p] for p in NOT_TEMPORARY]
    candidates += [["employee:create", "employee:read", p] for p in NOT_TEMPORARY]
    candidates += [["credential:reset", p] for p in NOT_TEMPORARY]

    mismatches, other_errors, accepted = [], [], 0
    for permissions in candidates:
        outcome = attempt(
            app,
            INSERT_PERMISSIONS,
            {"c": co.id, "e": _id(co, "employee"), "p": permissions, "m": 60, "why": REASON},
        )
        database_accepts = outcome == 1
        if not database_accepts and check_violated(outcome) is None:
            other_errors.append((permissions, outcome))  # e.g. "permission denied": not a CHECK decision
        accepted += database_accepts
        if database_accepts != python_accepts(permissions):
            mismatches.append((permissions, database_accepts))

    assert other_errors == []
    assert mismatches == []
    assert len(candidates) == 2048 + 3 * len(NOT_TEMPORARY)
    assert 0 < accepted < 2048  # a real decision, not "everything" or "nothing"


# ------------------------------------------------------------------ the list never changes


@pytest.mark.parametrize(
    "new_permissions_sql",
    [
        pytest.param("ARRAY['employee:create', 'employee:read']", id="narrower"),
        pytest.param(
            "ARRAY['employee:create', 'employee:invite', 'employee:read', 'employee:offboard']", id="wider"
        ),
        pytest.param("ARRAY['employee:invite', 'employee:create', 'employee:read']", id="same-set-reordered"),
    ],
)
def test_a_permission_list_never_changes_for_the_runtime_role_or_the_superuser(
    superuser, app, co, new_permissions_sql
) -> None:
    statement = f"UPDATE {TABLE} SET permissions = {new_permissions_sql} WHERE id = :i"  # noqa: S608
    request_id = ask(app, co, "employee", ALICE)
    runtime = attempt(app, statement, {"i": request_id})
    assert refused(runtime, PERMISSION_DENIED)  # the runtime role has no UPDATE right on it

    # And the trigger stops even a role that has every right (this connection never commits).
    with superuser.connect() as su:
        seeded = seed_permission_request(su, co, "it_admin", ALICE)
        assert refused(attempt(su, statement, {"i": seeded}), "can never change")


def test_a_request_can_never_switch_between_a_role_and_a_permission_list(superuser, co) -> None:
    with superuser.connect() as su:  # never committed
        role_request = seed_access_request(su, co, "it_admin", shape="pending", role="hr_manager")
        permission_request = seed_permission_request(su, co, "hr_manager", ["credential:reset"])
        assert refused(change(su, role_request, role=None, permissions=ALICE), "can never change")
        assert refused(change(su, role_request, permissions=ALICE), "can never change")
        assert refused(change(su, permission_request, role="it_admin", permissions=None), "can never change")
        assert refused(change(su, permission_request, role="it_admin"), "can never change")


# ------------------------------------------------------------------ the Phase 6 lifecycle covers permission grants


def test_a_permission_grant_follows_the_same_lifecycle_and_keeps_its_list(app, co) -> None:
    request_id = ask(app, co, "employee", ALICE, minutes=30)
    admin = _id(co, "company_admin")

    own = change(app, request_id, status="approved", decided_by_employee_id=_id(co, "employee"))
    assert refused(own, "someone other than the requester")  # nobody decides their own request
    assert refused(
        change(app, request_id, status="approved", decided_by_employee_id=_id(co, "hr_manager")),
        "only an active company administrator",
    )

    app.execute(
        text(f"UPDATE {TABLE} SET status = 'approved', decided_by_employee_id = :a WHERE id = :i"),  # noqa: S608
        {"a": admin, "i": request_id},
    )
    approved = row(app, request_id)
    assert approved["status"] == "approved"
    assert approved["decided_at"] == approved["db_now"]
    assert approved["window"].total_seconds() == 30 * 60  # the database clock sets the window, as for roles
    assert approved["permissions"] == ALICE

    assert refused(change(app, request_id, status="expired"), "is not allowed now")  # still running
    app.execute(
        text(
            f"UPDATE {TABLE} SET status = 'revoked', closed_by_employee_id = :a,"  # noqa: S608
            " close_reason = 'administrator' WHERE id = :i"
        ),
        {"a": admin, "i": request_id},
    )
    revoked = row(app, request_id)
    assert (revoked["status"], revoked["closed_at"], revoked["permissions"]) == (
        "revoked",
        revoked["db_now"],
        ALICE,
    )


def test_one_open_request_per_employee_across_both_kinds(app, co) -> None:
    ask_role(app, co, "employee", "it_admin")
    second = attempt(
        app, INSERT_PERMISSIONS, {"c": co.id, "e": _id(co, "employee"), "p": ALICE, "m": 60, "why": REASON}
    )
    assert isinstance(second, IntegrityError) and isinstance(second.orig, psycopg.errors.UniqueViolation)

    ask(app, co, "hr_manager", ["credential:reset"])  # and the other way round
    reverse = attempt(
        app,
        f"INSERT INTO {TABLE} (company_id, employee_id, role, duration_minutes, reason)"  # noqa: S608
        " VALUES (:c, :e, 'it_admin', 60, :why)",
        {"c": co.id, "e": _id(co, "hr_manager"), "why": REASON},
    )
    assert isinstance(reverse, IntegrityError) and isinstance(reverse.orig, psycopg.errors.UniqueViolation)


# ------------------------------------------------------------------ company isolation (row-level security)


def test_each_company_sees_and_changes_only_its_own_permission_grants(
    app_engine, app, co, other, superuser
) -> None:
    with superuser.begin() as su:  # committed, so only row-level security can hide it from `app`
        theirs = seed_permission_request(su, other, "it_admin", ["credential:reset"])
    try:
        assert count(app, f"SELECT count(*) FROM {TABLE} WHERE id = :i", {"i": theirs}) == 0  # noqa: S608
        assert count(app, f"SELECT count(*) FROM {TABLE} WHERE company_id <> :c", {"c": co.id}) == 0  # noqa: S608
        assert change(app, theirs, status="cancelled", close_reason="company_suspended") == 0
        smuggled = attempt(
            app,
            INSERT_PERMISSIONS,
            {"c": other.id, "e": _id(other, "hr_manager"), "p": ALICE, "m": 60, "why": REASON},
        )
        assert refused(smuggled, RLS_VIOLATION)
        foreign_person = attempt(
            app,
            INSERT_PERMISSIONS,
            {"c": co.id, "e": _id(other, "hr_manager"), "p": ALICE, "m": 60, "why": REASON},
        )
        assert isinstance(
            foreign_person, IntegrityError
        )  # composite foreign key: a person of THIS company only
        with app_engine.connect() as bare:  # no tenant context at all
            assert count(bare, f"SELECT count(*) FROM {TABLE}") == 0  # noqa: S608
        with superuser.connect() as su:
            assert row(su, theirs)["status"] == "pending"
    finally:
        delete_rows(superuser, theirs)


# ------------------------------------------------------------------ upgrade and downgrade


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
    """Everything about the table and every privilege in the schema. Columns are compared by name (a dropped
    and re-added column gets a new attnum, which is not a difference anyone can observe)."""
    queries = {
        "version": "SELECT version_num FROM accesshub.alembic_version",
        "columns": "SELECT column_name, data_type, udt_name, is_nullable, column_default"
        " FROM information_schema.columns"
        " WHERE table_schema = 'accesshub' AND table_name = 'privileged_access_requests' ORDER BY 1",
        "constraints": "SELECT conname, pg_get_constraintdef(oid), convalidated FROM pg_constraint"
        " WHERE conrelid = to_regclass(:table) ORDER BY 1",
        "indexes": "SELECT indexname, indexdef FROM pg_indexes"
        " WHERE schemaname = 'accesshub' AND tablename = 'privileged_access_requests' ORDER BY 1",
        "triggers": "SELECT tgname, tgenabled, pg_get_triggerdef(oid) FROM pg_trigger"
        " WHERE tgrelid = to_regclass(:table) AND NOT tgisinternal ORDER BY 1",
        "policies": "SELECT policyname, cmd, qual, with_check FROM pg_policies"
        " WHERE schemaname = 'accesshub' AND tablename = 'privileged_access_requests' ORDER BY 1",
        "rls": "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = to_regclass(:table)",
        "rules_function": "SELECT prosrc, proacl::text, pg_get_userbyid(proowner) FROM pg_proc"
        " WHERE oid = to_regprocedure(:rules)",
        "helper": "SELECT prosrc, proacl::text FROM pg_proc WHERE oid = to_regprocedure(:helper)",
        "table_privileges": "SELECT table_name, grantee, privilege_type FROM information_schema.table_privileges"
        " WHERE table_schema = 'accesshub' ORDER BY 1, 2, 3",
        "column_privileges": "SELECT table_name, grantee, privilege_type, column_name"
        " FROM information_schema.column_privileges WHERE table_schema = 'accesshub' ORDER BY 1, 2, 3, 4",
        "rows": "SELECT (to_jsonb(t) - 'permissions')::text FROM accesshub.privileged_access_requests t ORDER BY id",
    }
    with superuser.connect() as su:
        names = {"table": TABLE, "rules": RULES, "helper": HELPER}
        state = {name: [tuple(r) for r in su.execute(text(sql), names)] for name, sql in queries.items()}
    state["version"] = state["version"][0][0]
    return state


def _permission_rows(superuser: Engine) -> int:
    with superuser.connect() as su:
        return su.execute(text(f"SELECT count(*) FROM {TABLE} WHERE permissions IS NOT NULL")).scalar_one()  # noqa: S608


def test_downgrade_refuses_while_any_permission_grant_exists_even_one_the_owner_could_not_see(
    test_database, superuser, co
) -> None:
    """The migration owner is under FORCEd RLS with no tenant context, so a naive check would see nothing and
    drop the column. The real check switches FORCE off first; the refusal rolls everything back."""
    with superuser.begin() as su:
        grant = seed_permission_request(su, co, "employee", ALICE)
    try:
        before = _state(superuser)
        assert before["version"] == HEAD

        with pytest.raises(OperationalError) as stopped:
            _alembic(test_database, "downgrade", PREVIOUS)

        assert isinstance(stopped.value.orig, psycopg.errors.ObjectInUse)
        assert "permission grants exist" in str(stopped.value)
        assert _state(superuser) == before  # version, column, rows, FORCE RLS and every privilege: unchanged
    finally:
        delete_rows(superuser, grant)


def test_with_only_role_rows_the_downgrade_restores_0007_exactly_and_the_upgrade_keeps_every_row(
    test_database, superuser
) -> None:
    """Upgrade from 0007 on a table that already holds role rows in every shape: they stay byte-for-byte the
    same, with no permission list. Down and up again gives exactly the same state."""
    with superuser.begin() as su:
        company = seed_company(su, f"pam7r{uuid.uuid4().hex[:6]}")
        shapes = {
            "hr_manager": "pending",
            "it_admin": "running",
            "suspended": "over",
            "invited": "stale_pending",
        }
        for person, shape in shapes.items():
            seed_access_request(su, company, person, shape=shape, role="hr_manager")
    assert _permission_rows(superuser) == 0  # every earlier test cleaned up after itself
    at_head = _state(superuser)
    assert len(at_head["rows"]) >= 5

    try:
        _alembic(test_database, "downgrade", PREVIOUS)
        down = _state(superuser)

        assert down["version"] == PREVIOUS
        assert down["rows"] == at_head["rows"]  # every role request, exactly as it was
        assert {c[0]: c[3] for c in down["columns"]}.get("role") == "NO"  # role is NOT NULL again
        assert "permissions" not in {c[0] for c in down["columns"]}
        assert down["constraints"] == [c for c in at_head["constraints"] if c[0] not in NEW_CHECKS]
        assert down["rules_function"] == [
            (BODY_0007, *at_head["rules_function"][0][1:])
        ]  # 0007's body, same ACL
        assert down["helper"] == []
        assert down["rls"] == [(True, True)]  # FORCE RLS is on again
        for unchanged in ("indexes", "triggers", "policies", "table_privileges"):
            assert down[unchanged] == at_head[unchanged], unchanged
        # The only privileges that went away are those on the dropped column; no other table changed.
        gone = set(at_head["column_privileges"]) - set(down["column_privileges"])
        assert {(c[0], c[3]) for c in gone} == {("privileged_access_requests", "permissions")}
        assert set(down["column_privileges"]) <= set(at_head["column_privileges"])
        assert (APP_ROLE, "INSERT") in {(c[1], c[2]) for c in gone}

        _alembic(test_database, "upgrade", HEAD)
        assert _state(superuser) == at_head
        assert _permission_rows(superuser) == 0  # the upgrade gave no existing row a permission list
    finally:
        if _state(superuser)["version"] != HEAD:
            _alembic(test_database, "upgrade", HEAD)
