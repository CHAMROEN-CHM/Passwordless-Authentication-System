"""Tenant schema with Row-Level Security (Phase 2).

Creates companies, platform_admins, departments, employees, employee_roles and audit_events,
the tenant-context helper functions, RLS policies, an append-only audit trigger and
least-privilege grants for the runtime role. See docs/phase-2-design.md, section 4.

Revision ID: 0002_tenant_schema_and_rls
Revises: 0001_baseline
Create Date: 2026-11-20
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from alembic import context, op

revision: str = "0002_tenant_schema_and_rls"
down_revision: str | None = "0001_baseline"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _app_role() -> str:
    role = context.config.attributes["app_role"]
    if not ROLE_NAME.fullmatch(role):  # it is placed into SQL as an identifier, so validate it
        raise ValueError(f"Refusing unexpected runtime role name: {role!r}")
    return role


# --------------------------------------------------------------------------- helper functions
# "No context" must mean "no rows": after SET LOCAL ends, a pooled connection reads '' (not NULL),
# so NULLIF turns that into NULL, and "company_id = NULL" is never true.
FUNCTIONS = """
CREATE FUNCTION accesshub.current_company_id() RETURNS uuid
    LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(pg_catalog.current_setting('app.company_id', true), '')::uuid $$;

CREATE FUNCTION accesshub.current_user_sub() RETURNS uuid
    LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(pg_catalog.current_setting('app.user_sub', true), '')::uuid $$;
"""

TABLES = r"""
CREATE TABLE accesshub.companies (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name             text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    slug             text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$'),
    status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    keycloak_org_id  uuid NOT NULL UNIQUE,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE accesshub.platform_admins (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    keycloak_user_id  uuid NOT NULL UNIQUE,
    created_at        timestamptz NOT NULL DEFAULT now()
);

-- Derived by the DATABASE from the authenticated user's id; not a flag the app could set wrongly.
CREATE FUNCTION accesshub.is_platform_admin() RETURNS boolean
    LANGUAGE sql STABLE
    AS $$ SELECT EXISTS (SELECT 1 FROM accesshub.platform_admins
                         WHERE keycloak_user_id = accesshub.current_user_sub()) $$;

CREATE TABLE accesshub.departments (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id  uuid NOT NULL REFERENCES accesshub.companies (id),
    name        text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT departments_company_id_id_key UNIQUE (company_id, id)   -- target of composite FKs
);
CREATE UNIQUE INDEX departments_company_name_key ON accesshub.departments (company_id, lower(name));

CREATE TABLE accesshub.employees (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id        uuid NOT NULL REFERENCES accesshub.companies (id),
    keycloak_user_id  uuid NOT NULL UNIQUE,
    email             text NOT NULL UNIQUE
                      CHECK (email = lower(email) AND char_length(email) BETWEEN 3 AND 254),
    first_name        text NOT NULL CHECK (char_length(first_name) BETWEEN 1 AND 100),
    last_name         text NOT NULL CHECK (char_length(last_name) BETWEEN 1 AND 100),
    job_title         text NULL CHECK (char_length(job_title) BETWEEN 1 AND 150),
    department_id     uuid NULL,
    status            text NOT NULL DEFAULT 'invited'
                      CHECK (status IN ('invited', 'active', 'suspended', 'offboarded')),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    activated_at      timestamptz NULL,
    offboarded_at     timestamptz NULL,
    CONSTRAINT employees_company_id_id_key UNIQUE (company_id, id),
    -- An employee can only belong to a department of THEIR OWN company.
    CONSTRAINT employees_department_same_company_fkey
        FOREIGN KEY (company_id, department_id) REFERENCES accesshub.departments (company_id, id),
    CONSTRAINT employees_offboarded_at_matches_status
        CHECK ((status = 'offboarded') = (offboarded_at IS NOT NULL))
);

CREATE TABLE accesshub.employee_roles (
    company_id      uuid NOT NULL,
    employee_id     uuid NOT NULL,
    role            text NOT NULL CHECK (role IN ('company_admin', 'hr_manager', 'it_admin')),
    granted_by_sub  uuid NOT NULL,
    granted_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (employee_id, role),
    -- A role can only be held by an employee of the SAME company.
    CONSTRAINT employee_roles_employee_same_company_fkey
        FOREIGN KEY (company_id, employee_id) REFERENCES accesshub.employees (company_id, id)
);
CREATE INDEX employee_roles_company_idx ON accesshub.employee_roles (company_id);

CREATE TABLE accesshub.audit_events (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at  timestamptz NOT NULL DEFAULT now(),          -- database clock, not the caller's
    company_id   uuid NULL REFERENCES accesshub.companies (id),
    actor_type   text NOT NULL CHECK (actor_type IN ('employee', 'platform_admin', 'system', 'unknown')),
    actor_id     uuid NULL,
    actor_sub    uuid NULL,
    action       text NOT NULL CHECK (action ~ '^[a-z_]+(\.[a-z_]+)+$' AND char_length(action) <= 100),
    target_type  text NULL CHECK (char_length(target_type) <= 50),
    target_id    uuid NULL,
    outcome      text NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    reason       text NULL CHECK (char_length(reason) <= 200),
    request_id   uuid NOT NULL,
    ip_address   inet NULL,
    user_agent   text NULL CHECK (char_length(user_agent) <= 256),
    details      jsonb NOT NULL DEFAULT '{}'::jsonb
                 CHECK (jsonb_typeof(details) = 'object' AND pg_column_size(details) <= 4096)
);
CREATE INDEX audit_events_company_time_idx ON accesshub.audit_events (company_id, occurred_at DESC);

-- Append-only, even for the table owner: corrections are new events, never edits.
CREATE FUNCTION accesshub.reject_audit_change() RETURNS trigger
    LANGUAGE plpgsql
    AS $$ BEGIN
        RAISE EXCEPTION 'audit_events is append-only: % is not allowed', TG_OP
            USING ERRCODE = 'insufficient_privilege';
    END $$;
CREATE TRIGGER audit_events_no_update_or_delete
    BEFORE UPDATE OR DELETE ON accesshub.audit_events
    FOR EACH ROW EXECUTE FUNCTION accesshub.reject_audit_change();
CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON accesshub.audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION accesshub.reject_audit_change();
"""

# --------------------------------------------------------------------------- row-level security
POLICIES = """
-- companies: your own company, or everything for platform admins.
ALTER TABLE accesshub.companies ENABLE ROW LEVEL SECURITY;
ALTER TABLE accesshub.companies FORCE ROW LEVEL SECURITY;
CREATE POLICY companies_read ON accesshub.companies FOR SELECT
    USING (id = accesshub.current_company_id() OR accesshub.is_platform_admin());
CREATE POLICY companies_create ON accesshub.companies FOR INSERT
    WITH CHECK (accesshub.is_platform_admin());
CREATE POLICY companies_change ON accesshub.companies FOR UPDATE
    USING (id = accesshub.current_company_id() OR accesshub.is_platform_admin())
    WITH CHECK (id = accesshub.current_company_id() OR accesshub.is_platform_admin());

-- platform_admins: you can only check whether YOU are one (no enumeration). Not FORCEd, so the
-- owner-run CLI can add administrators.
ALTER TABLE accesshub.platform_admins ENABLE ROW LEVEL SECURITY;
CREATE POLICY platform_admins_self ON accesshub.platform_admins FOR SELECT
    USING (keycloak_user_id = accesshub.current_user_sub());

ALTER TABLE accesshub.departments ENABLE ROW LEVEL SECURITY;
ALTER TABLE accesshub.departments FORCE ROW LEVEL SECURITY;
CREATE POLICY departments_tenant ON accesshub.departments FOR ALL
    USING (company_id = accesshub.current_company_id())
    WITH CHECK (company_id = accesshub.current_company_id());

-- employees: your company's rows; plus your OWN row before the company is known (identity lookup).
ALTER TABLE accesshub.employees ENABLE ROW LEVEL SECURITY;
ALTER TABLE accesshub.employees FORCE ROW LEVEL SECURITY;
CREATE POLICY employees_read ON accesshub.employees FOR SELECT
    USING (company_id = accesshub.current_company_id()
           OR keycloak_user_id = accesshub.current_user_sub());
CREATE POLICY employees_create ON accesshub.employees FOR INSERT
    WITH CHECK (company_id = accesshub.current_company_id());
CREATE POLICY employees_change ON accesshub.employees FOR UPDATE
    USING (company_id = accesshub.current_company_id())
    WITH CHECK (company_id = accesshub.current_company_id());

ALTER TABLE accesshub.employee_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE accesshub.employee_roles FORCE ROW LEVEL SECURITY;
CREATE POLICY employee_roles_tenant ON accesshub.employee_roles FOR ALL
    USING (company_id = accesshub.current_company_id())
    WITH CHECK (company_id = accesshub.current_company_id());

-- audit_events: your company's events; platform admins also see platform-level (NULL) events.
-- Writes must match the current context exactly (NULL context -> NULL company only).
ALTER TABLE accesshub.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE accesshub.audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_events_read ON accesshub.audit_events FOR SELECT
    USING (company_id = accesshub.current_company_id()
           OR (company_id IS NULL AND accesshub.is_platform_admin()));
CREATE POLICY audit_events_write ON accesshub.audit_events FOR INSERT
    WITH CHECK (company_id IS NOT DISTINCT FROM accesshub.current_company_id());
"""


def _grants(app: str) -> str:
    # `app` is an identifier (SQL cannot bind identifiers) and was validated by ROLE_NAME in _app_role().
    return f"""
GRANT SELECT, INSERT ON accesshub.companies TO "{app}";
GRANT UPDATE (name, status, updated_at) ON accesshub.companies TO "{app}";   -- never slug / org id

GRANT SELECT ON accesshub.platform_admins TO "{app}";

GRANT SELECT, INSERT, UPDATE, DELETE ON accesshub.departments TO "{app}";

GRANT SELECT, INSERT ON accesshub.employees TO "{app}";
-- Never company_id, keycloak_user_id (identity link) or email (immutable in Phase 2).
GRANT UPDATE (first_name, last_name, job_title, department_id, status,
              updated_at, activated_at, offboarded_at) ON accesshub.employees TO "{app}";

GRANT SELECT, INSERT, DELETE ON accesshub.employee_roles TO "{app}";

GRANT SELECT ON accesshub.audit_events TO "{app}";
-- id and occurred_at are always generated by the database.
GRANT INSERT (company_id, actor_type, actor_id, actor_sub, action, target_type, target_id,
              outcome, reason, request_id, ip_address, user_agent, details)
    ON accesshub.audit_events TO "{app}";

REVOKE ALL ON FUNCTION accesshub.current_company_id(), accesshub.current_user_sub(),
                       accesshub.is_platform_admin(), accesshub.reject_audit_change() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION accesshub.current_company_id(), accesshub.current_user_sub(),
                          accesshub.is_platform_admin() TO "{app}";
"""  # noqa: S608


def upgrade() -> None:
    op.execute(FUNCTIONS)
    op.execute(TABLES)
    op.execute(POLICIES)
    op.execute(_grants(_app_role()))


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE accesshub.audit_events;
        DROP FUNCTION accesshub.reject_audit_change();
        DROP TABLE accesshub.employee_roles;
        DROP TABLE accesshub.employees;
        DROP TABLE accesshub.departments;
        DROP FUNCTION accesshub.is_platform_admin();
        DROP TABLE accesshub.platform_admins;
        DROP TABLE accesshub.companies;
        DROP FUNCTION accesshub.current_user_sub();
        DROP FUNCTION accesshub.current_company_id();
        """
    )
