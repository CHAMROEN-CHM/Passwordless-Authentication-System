"""Fine-grained temporary permissions (Phase 7, ADR-0017): `privileged_access_requests.permissions`.

Phase 6 lets an employee ask for a whole temporary ROLE (`hr_manager` or `it_admin`). Phase 7 also lets
them ask for only the PERMISSIONS a task needs, for example `employee:create` + `employee:invite`
(+ `employee:read`, which the API adds as a companion). Both kinds of request live in the same table, so
every Phase 6 protection - the status trigger, the database clock, the approver rules, one open request per
employee, FORCE row-level security, no DELETE - covers both. This migration only changes the table's shape:

* `role` becomes nullable and a new `permissions text[]` column is added. A row has EXACTLY ONE of them
  (a NULL role would otherwise pass the old `role IN (...)` CHECK, so that rule is essential);
* a permission list is one-dimensional, not empty, has no NULL entry and no duplicate (a CHECK cannot use a
  sub-query, so "no duplicate" is a tiny IMMUTABLE helper function);
* every entry belongs to the HR family, or every entry belongs to the IT family - never both, and never a
  name outside them (unknown, a baseline permission, or one that may never be temporary). The two lists are
  ROLE_PERMISSIONS["hr_manager"] and ROLE_PERMISSIONS["it_admin"] at the time of writing;
  tests/integration/test_migration_0008.py proves they still match the Python rules;
* companions: if update, suspend, reactivate, offboard or invite is present, `employee:read` is present too
  (defence in depth: the API adds it before inserting);
* `permissions` joins the columns that can never change after creation (the existing trigger function),
  for every role, the table owner included.

Existing rows need no change: they have a role and no permission list. The runtime role gets INSERT on the new
column (never UPDATE) and EXECUTE on the helper (it evaluates the CHECK on every insert and update).

Downgrade: refuses while ANY permission grant exists - those rows are audit history and a role-only table
cannot hold them. Like 0007, the check switches FORCE RLS off first (inside the same transaction) so the owner
really sees every company's rows, and switches it back on at the end. If the check fails, the whole migration
transaction is rolled back. With only role rows it restores exactly the 0007 table and trigger function.

Revision ID: 0008_access_request_permissions
Revises: 0007_privileged_access_requests
Create Date: 2026-12-08
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from alembic import context, op

revision: str = "0008_access_request_permissions"
down_revision: str | None = "0007_privileged_access_requests"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _app_role() -> str:
    role = context.config.attributes["app_role"]
    if not ROLE_NAME.fullmatch(role):  # it is placed into SQL as an identifier, so validate it
        raise ValueError(f"Refusing unexpected runtime role name: {role!r}")
    return role


HELPER = """
-- A CHECK constraint cannot contain a sub-query, so "no duplicate entries" is this tiny function.
-- It runs with the caller's rights (SECURITY INVOKER, the default) and a fixed search_path.
CREATE FUNCTION accesshub.text_array_has_no_duplicates(a text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    SET search_path = pg_catalog
    AS $$ SELECT count(DISTINCT x) = count(*) FROM unnest(a) AS x $$;
REVOKE ALL ON FUNCTION accesshub.text_array_has_no_duplicates(text[]) FROM PUBLIC;
"""

# A CHECK constraint PASSES when its expression is NULL, so every rule below is written so NULL cannot slip
# through: an empty array has array_ndims() = NULL (-> ELSE false); "= ANY" on an array holding a NULL is NULL
# (-> COALESCE false); "<@" and "&&" never match a NULL entry.
COLUMN_AND_CHECKS = """
ALTER TABLE accesshub.privileged_access_requests
    ALTER COLUMN role DROP NOT NULL,
    ADD COLUMN permissions text[] NULL,
    ADD CONSTRAINT privileged_access_requests_role_xor_permissions
        CHECK ((role IS NULL) <> (permissions IS NULL)),
    -- CASE fixes the order: array_position() raises an error on a multi-dimensional array.
    ADD CONSTRAINT privileged_access_requests_permissions_shape
        CHECK (permissions IS NULL OR CASE WHEN array_ndims(permissions) = 1
                                           THEN cardinality(permissions) >= 1
                                                AND array_position(permissions, NULL) IS NULL
                                                AND accesshub.text_array_has_no_duplicates(permissions)
                                           ELSE false END),
    -- HR family = ROLE_PERMISSIONS[hr_manager]; IT family = ROLE_PERMISSIONS[it_admin] (ADR-0017, Decision C)
    ADD CONSTRAINT privileged_access_requests_permissions_one_family
        CHECK (permissions IS NULL
               OR permissions <@ ARRAY['department:manage', 'employee:read', 'employee:create',
                                       'employee:update', 'employee:suspend', 'employee:reactivate',
                                       'employee:offboard', 'employee:invite', 'role:read']::text[]
               OR permissions <@ ARRAY['employee:read', 'employee:suspend', 'credential:read',
                                       'credential:reset', 'role:read']::text[]),
    -- Companions (ADR-0017, Decision D): nothing for employee:create or credential:reset.
    ADD CONSTRAINT privileged_access_requests_permissions_companions
        CHECK (permissions IS NULL
               OR NOT (permissions && ARRAY['employee:update', 'employee:suspend', 'employee:reactivate',
                                            'employee:offboard', 'employee:invite']::text[])
               OR COALESCE('employee:read' = ANY (permissions), false));
"""

# The trigger function body EXACTLY as migration 0007 created it. The downgrade puts it back; the upgrade
# changes only the list of columns that can never change (test_migration_0008.py checks both).
RULES_0007 = """
    DECLARE
        -- now() is the transaction's start: one consistent "current time" for the whole change.
        still_pending boolean := OLD.requested_at > now() - interval '24 hours';
        still_running boolean := OLD.expires_at IS NOT NULL AND OLD.expires_at > now();
    BEGIN
        IF ROW(NEW.id, NEW.company_id, NEW.employee_id, NEW.role, NEW.duration_minutes, NEW.reason,
               NEW.requested_at)
           IS DISTINCT FROM
           ROW(OLD.id, OLD.company_id, OLD.employee_id, OLD.role, OLD.duration_minutes, OLD.reason,
               OLD.requested_at) THEN
            RAISE EXCEPTION 'what was requested, by whom and when can never change'
                USING ERRCODE = 'check_violation';
        END IF;
        IF NOT ((OLD.status = 'pending'  AND NEW.status IN ('approved', 'rejected', 'cancelled')
                                         AND still_pending)
             OR (OLD.status = 'pending'  AND NEW.status = 'expired' AND NOT still_pending)
             OR (OLD.status = 'approved' AND NEW.status = 'revoked' AND still_running)
             OR (OLD.status = 'approved' AND NEW.status = 'expired' AND NOT still_running)) THEN
            RAISE EXCEPTION 'privileged access request status change % -> % is not allowed now',
                OLD.status, NEW.status USING ERRCODE = 'check_violation';
        END IF;

        IF NEW.status IN ('approved', 'rejected') THEN
            IF NEW.decided_by_employee_id IS NULL OR NEW.decided_by_employee_id = OLD.employee_id THEN
                RAISE EXCEPTION 'a request is decided by someone other than the requester'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM accesshub.employees e
                  JOIN accesshub.employee_roles r ON r.company_id = e.company_id AND r.employee_id = e.id
                 WHERE e.company_id = OLD.company_id AND e.id = NEW.decided_by_employee_id
                   AND e.status = 'active' AND r.role = 'company_admin'
            ) THEN
                RAISE EXCEPTION 'only an active company administrator of the same company may decide'
                    USING ERRCODE = 'check_violation';
            END IF;
            NEW.decided_at := now();
        ELSIF NEW.decided_by_employee_id IS DISTINCT FROM OLD.decided_by_employee_id THEN
            RAISE EXCEPTION 'the deciding employee is recorded once, with the decision'
                USING ERRCODE = 'check_violation';
        ELSE
            NEW.decided_at := OLD.decided_at;
        END IF;

        IF NEW.status = 'approved' THEN
            IF NOT EXISTS (
                SELECT 1 FROM accesshub.employees e
                 WHERE e.company_id = OLD.company_id AND e.id = OLD.employee_id AND e.status = 'active'
            ) THEN
                RAISE EXCEPTION 'temporary access is only for active employees'
                    USING ERRCODE = 'check_violation';
            END IF;
            NEW.expires_at := now() + OLD.duration_minutes * interval '1 minute';
        ELSE
            NEW.expires_at := OLD.expires_at;
        END IF;

        IF NEW.close_reason = 'administrator' AND NOT EXISTS (
            SELECT 1 FROM accesshub.employees e
              JOIN accesshub.employee_roles r ON r.company_id = e.company_id AND r.employee_id = e.id
             WHERE e.company_id = OLD.company_id AND e.id = NEW.closed_by_employee_id
               AND e.status = 'active' AND r.role = 'company_admin'
        ) THEN
            RAISE EXCEPTION 'only an active company administrator may revoke as administrator'
                USING ERRCODE = 'check_violation';
        END IF;

        -- closed_at is when it stopped counting: now, or - for "expired" - the moment its time ran out.
        NEW.closed_at := CASE
            WHEN NEW.status IN ('rejected', 'cancelled', 'revoked') THEN now()
            WHEN NEW.status = 'expired' AND OLD.status = 'approved' THEN OLD.expires_at
            WHEN NEW.status = 'expired' THEN OLD.requested_at + interval '24 hours'
            ELSE NULL
        END;
        RETURN NEW;
    END"""

_IMMUTABLE_0007 = """
        IF ROW(NEW.id, NEW.company_id, NEW.employee_id, NEW.role, NEW.duration_minutes, NEW.reason,
               NEW.requested_at)
           IS DISTINCT FROM
           ROW(OLD.id, OLD.company_id, OLD.employee_id, OLD.role, OLD.duration_minutes, OLD.reason,
               OLD.requested_at) THEN"""
_IMMUTABLE_0008 = """
        IF ROW(NEW.id, NEW.company_id, NEW.employee_id, NEW.role, NEW.permissions, NEW.duration_minutes,
               NEW.reason, NEW.requested_at)
           IS DISTINCT FROM
           ROW(OLD.id, OLD.company_id, OLD.employee_id, OLD.role, OLD.permissions, OLD.duration_minutes,
               OLD.reason, OLD.requested_at) THEN"""
if RULES_0007.count(_IMMUTABLE_0007) != 1:  # never apply a half-done replacement
    raise RuntimeError("migration 0008: the 0007 immutable-column check was not found exactly once")
RULES_0008 = RULES_0007.replace(_IMMUTABLE_0007, _IMMUTABLE_0008)


def _rules_function(body: str) -> str:
    # CREATE OR REPLACE keeps the function's owner, its ACL (REVOKE ALL FROM PUBLIC) and the trigger itself.
    return (
        "CREATE OR REPLACE FUNCTION accesshub.enforce_privileged_access_rules() RETURNS trigger\n"
        "    LANGUAGE plpgsql\n"
        f"    AS $${body} $$;\n"
    )


def _grants(app: str) -> str:
    # `app` is an identifier (SQL cannot bind identifiers) and was validated by ROLE_NAME in _app_role().
    return f"""
-- The requester chooses the permission list (the API validates it and adds companions first). Never UPDATE:
-- the list can never change after creation. SELECT already covers the whole table; still no DELETE.
GRANT INSERT (permissions) ON accesshub.privileged_access_requests TO "{app}";
-- Whoever inserts or updates a row evaluates the CHECK constraints, and so calls the helper.
GRANT EXECUTE ON FUNCTION accesshub.text_array_has_no_duplicates(text[]) TO "{app}";
"""  # noqa: S608


def _revoke(app: str) -> str:
    return f"""
REVOKE INSERT (permissions) ON accesshub.privileged_access_requests FROM "{app}";
REVOKE EXECUTE ON FUNCTION accesshub.text_array_has_no_duplicates(text[]) FROM "{app}";
"""  # noqa: S608


def upgrade() -> None:
    # ALTER TABLE locks the table: fail after 5 s instead of queueing behind a long transaction (and making
    # every later request queue behind this migration). Transaction-scoped.
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.execute(HELPER)
    op.execute(COLUMN_AND_CHECKS)
    op.execute(_rules_function(RULES_0008))
    op.execute(_grants(_app_role()))


def downgrade() -> None:
    app = _app_role()
    # The owner is subject to FORCEd RLS and would see no rows at all; switch FORCE off (same transaction) so
    # the check really covers every company. Any permission grant -> exception -> the whole transaction is
    # rolled back, FORCE included.
    op.execute(
        """
        SET LOCAL lock_timeout = '5s';
        ALTER TABLE accesshub.privileged_access_requests NO FORCE ROW LEVEL SECURITY;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM accesshub.privileged_access_requests WHERE permissions IS NOT NULL) THEN
                RAISE EXCEPTION 'permission grants exist: refusing to drop their history'
                    USING ERRCODE = 'object_in_use';
            END IF;
        END $$;
        """
    )
    op.execute(_rules_function(RULES_0007))
    op.execute(_revoke(app))
    op.execute(
        """
        ALTER TABLE accesshub.privileged_access_requests
            DROP CONSTRAINT privileged_access_requests_permissions_companions,
            DROP CONSTRAINT privileged_access_requests_permissions_one_family,
            DROP CONSTRAINT privileged_access_requests_permissions_shape,
            DROP CONSTRAINT privileged_access_requests_role_xor_permissions,
            DROP COLUMN permissions,
            ALTER COLUMN role SET NOT NULL;
        DROP FUNCTION accesshub.text_array_has_no_duplicates(text[]);
        -- 0007's downgrade dropped the whole table, so it never needed this; 0008's keeps the table.
        ALTER TABLE accesshub.privileged_access_requests FORCE ROW LEVEL SECURITY;
        """
    )
