"""HR application access role (Phase 5.1, docs/phase-5-plan.md section 4.1).

Allows the role `hr_app_user` in accesshub.employee_roles. It is AccessHub's record of "may use the HR
application": the API grants it NO permission (app/authz/permissions.py) and mirrors it to the Keycloak client
role `hr-app:user`, which the HR application checks (decision D1).

Only the CHECK constraint on employee_roles.role changes. No row, privilege, policy or trigger changes.

Downgrade: back to the three roles of 0002. It cannot succeed while an `hr_app_user` row exists - PostgreSQL
validates the restored CHECK against EVERY row (constraint validation is not filtered by row-level security),
the statement fails and the whole migration transaction is rolled back. No row is ever deleted by it.

Revision ID: 0006_hr_app_access_role
Revises: 0005_employee_activation_rules
Create Date: 2026-12-06
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0006_hr_app_access_role"
down_revision: str | None = "0005_employee_activation_rules"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLES_0002 = "'company_admin', 'hr_manager', 'it_admin'"
ROLES_0006 = "'company_admin', 'hr_manager', 'it_admin', 'hr_app_user'"

# PostgreSQL's own name for the inline column CHECK of 0002: `role text NOT NULL CHECK (role IN (...))`.
CONSTRAINT = "employee_roles_role_check"


def _replace_role_check(roles: str) -> str:
    # Constants only (no input reaches this SQL). lock_timeout: fail after 5 s instead of queueing behind a
    # long transaction; the brief ACCESS EXCLUSIVE lock covers accesshub.employee_roles only.
    return f"""
SET LOCAL lock_timeout = '5s';
DO $$ BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'accesshub.employee_roles'::regclass
           AND conname = '{CONSTRAINT}'
           AND contype = 'c'
    ) THEN
        RAISE EXCEPTION 'expected CHECK constraint {CONSTRAINT} on accesshub.employee_roles not found';
    END IF;
END $$;
ALTER TABLE accesshub.employee_roles DROP CONSTRAINT {CONSTRAINT};
ALTER TABLE accesshub.employee_roles ADD CONSTRAINT {CONSTRAINT} CHECK (role IN ({roles}));
"""  # noqa: S608


def upgrade() -> None:
    op.execute(_replace_role_check(ROLES_0006))


def downgrade() -> None:
    op.execute(_replace_role_check(ROLES_0002))
