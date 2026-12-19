"""Time-limited privileged access (Phase 6, ADR-0009): `privileged_access_requests`.

One row per request for a TEMPORARY role. An employee asks for `hr_manager` or `it_admin` for 15-240 minutes
with a reason; another person - an ACTIVE company administrator of the same company - approves or rejects it.
An approved row is a grant: the API adds its role to the requester's permissions while `expires_at > now()`,
judged by the DATABASE clock on every request (app/authz/principal.py). Nothing has to run when it ends.

What the database guarantees here, for every role, the table owner included (trigger + constraints):
* the request itself (who, which role, how long, why, when) never changes; only the status moves forward:
  pending -> approved | rejected | cancelled | expired, approved -> revoked | expired;
* every timestamp comes from the database clock: requested_at, decided_at, expires_at (= decided_at + the
  requested duration), closed_at; a pending request can be decided only within 24 hours, "expired" only
  after its time is really over, and "revoked" only while the grant is still running;
* nobody decides their own request; whoever decides is an ACTIVE company administrator of the SAME company,
  and only an ACTIVE employee can be approved;
* every person and decider belongs to the request's company (composite foreign keys);
* at most ONE open (pending or approved) request per employee, so an action never has two candidate grants.

The runtime role may insert only what a requester chooses (company, employee, role, duration, reason) and may
update only the status, the deciding / closing employee and the close reason. No DELETE: history stays.
Row-level security (FORCE) keeps every company's rows to itself.

Downgrade: refuses while ANY row exists (the rows are audit history; dropping them would lose it). The check
switches FORCE RLS off first, inside the same transaction, so the owner really sees every company's rows; if
the check fails the whole migration transaction - including that switch - is rolled back.

Revision ID: 0007_privileged_access_requests
Revises: 0006_hr_app_access_role
Create Date: 2026-12-07
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from alembic import context, op

revision: str = "0007_privileged_access_requests"
down_revision: str | None = "0006_hr_app_access_role"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _app_role() -> str:
    role = context.config.attributes["app_role"]
    if not ROLE_NAME.fullmatch(role):  # it is placed into SQL as an identifier, so validate it
        raise ValueError(f"Refusing unexpected runtime role name: {role!r}")
    return role


TABLE = """
CREATE TABLE accesshub.privileged_access_requests (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id              uuid NOT NULL,
    employee_id             uuid NOT NULL,                    -- who asks, and who would hold the role
    role                    text NOT NULL CHECK (role IN ('hr_manager', 'it_admin')),   -- never company_admin
    duration_minutes        integer NOT NULL CHECK (duration_minutes IN (15, 30, 60, 120, 240)),
    reason                  text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 500),
    status                  text NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled', 'expired',
                                              'revoked')),
    requested_at            timestamptz NOT NULL DEFAULT now(),
    decided_by_employee_id  uuid NULL,
    decided_at              timestamptz NULL,
    expires_at              timestamptz NULL,                 -- approved requests only
    closed_by_employee_id   uuid NULL,
    closed_at               timestamptz NULL,                 -- when it stopped counting
    close_reason            text NULL CHECK (close_reason IN ('requester', 'administrator',
                                                          'employee_suspended', 'employee_offboarded',
                                                          'passkeys_reset', 'company_suspended')),
    -- Requester, decider and closer are all employees of THE SAME company.
    CONSTRAINT privileged_access_requests_employee_same_company_fkey
        FOREIGN KEY (company_id, employee_id) REFERENCES accesshub.employees (company_id, id),
    CONSTRAINT privileged_access_requests_decider_same_company_fkey
        FOREIGN KEY (company_id, decided_by_employee_id) REFERENCES accesshub.employees (company_id, id),
    CONSTRAINT privileged_access_requests_closer_same_company_fkey
        FOREIGN KEY (company_id, closed_by_employee_id) REFERENCES accesshub.employees (company_id, id),
    -- Nobody decides their own request.
    CONSTRAINT privileged_access_requests_no_self_decision
        CHECK (decided_by_employee_id <> employee_id),
    -- The other columns always agree with the status (the trigger below writes every timestamp).
    CONSTRAINT privileged_access_requests_pending_has_no_outcome
        CHECK (status <> 'pending' OR (decided_by_employee_id IS NULL AND decided_at IS NULL
                                       AND expires_at IS NULL AND closed_by_employee_id IS NULL
                                       AND closed_at IS NULL AND close_reason IS NULL)),
    CONSTRAINT privileged_access_requests_decision_is_complete
        CHECK ((decided_by_employee_id IS NULL) = (decided_at IS NULL)),
    CONSTRAINT privileged_access_requests_decided_statuses
        CHECK (status NOT IN ('approved', 'rejected', 'revoked') OR decided_at IS NOT NULL),
    CONSTRAINT privileged_access_requests_cancelled_was_never_decided
        CHECK (status <> 'cancelled' OR decided_at IS NULL),
    CONSTRAINT privileged_access_requests_expiry_only_after_approval
        CHECK ((expires_at IS NOT NULL) = (decided_at IS NOT NULL AND status <> 'rejected')),
    CONSTRAINT privileged_access_requests_window_is_the_requested_duration
        CHECK (expires_at IS NULL OR expires_at - decided_at = duration_minutes * interval '1 minute'),
    CONSTRAINT privileged_access_requests_closed_at_matches_status
        CHECK ((closed_at IS NOT NULL) = (status IN ('rejected', 'cancelled', 'expired', 'revoked'))),
    CONSTRAINT privileged_access_requests_close_reason_matches_status
        CHECK ((close_reason IS NOT NULL) = (status IN ('cancelled', 'revoked'))),
    CONSTRAINT privileged_access_requests_cancel_is_not_a_decision
        CHECK (status <> 'cancelled' OR close_reason <> 'administrator'),
    -- A person closes it (requester, administrator, or whoever suspended / offboarded / reset the requester),
    -- except when the platform suspends the whole company.
    CONSTRAINT privileged_access_requests_closer_matches_reason
        CHECK ((closed_by_employee_id IS NOT NULL)
               = (close_reason IS NOT NULL AND close_reason <> 'company_suspended')),
    CONSTRAINT privileged_access_requests_requester_closes_their_own
        CHECK (close_reason <> 'requester' OR closed_by_employee_id = employee_id),
    CONSTRAINT privileged_access_requests_administrator_is_someone_else
        CHECK (close_reason <> 'administrator' OR closed_by_employee_id <> employee_id)
);
-- At most ONE open request per employee: whatever they do under a temporary role has exactly one grant behind
-- it. A request whose time is over must be closed ('expired') before the next one (the API does it lazily).
CREATE UNIQUE INDEX privileged_access_requests_one_open_per_employee
    ON accesshub.privileged_access_requests (employee_id) WHERE status IN ('pending', 'approved');
CREATE INDEX privileged_access_requests_company_time_idx
    ON accesshub.privileged_access_requests (company_id, requested_at DESC);

CREATE FUNCTION accesshub.enforce_privileged_access_rules() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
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
    END $$;
CREATE TRIGGER privileged_access_requests_status_rules
    BEFORE UPDATE ON accesshub.privileged_access_requests
    FOR EACH ROW EXECUTE FUNCTION accesshub.enforce_privileged_access_rules();
REVOKE ALL ON FUNCTION accesshub.enforce_privileged_access_rules() FROM PUBLIC;
"""

POLICIES = """
ALTER TABLE accesshub.privileged_access_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE accesshub.privileged_access_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY privileged_access_requests_tenant ON accesshub.privileged_access_requests FOR ALL
    USING (company_id = accesshub.current_company_id())
    WITH CHECK (company_id = accesshub.current_company_id());
"""


def _grants(app: str) -> str:
    # `app` is an identifier (SQL cannot bind identifiers) and was validated by ROLE_NAME in _app_role().
    return f"""
GRANT SELECT ON accesshub.privileged_access_requests TO "{app}";
-- Only what the requester chooses. id, status, requested_at and every outcome come from the database.
GRANT INSERT (company_id, employee_id, role, duration_minutes, reason)
    ON accesshub.privileged_access_requests TO "{app}";
-- The trigger writes decided_at, expires_at and closed_at; the API may not. No DELETE: history is kept.
GRANT UPDATE (status, decided_by_employee_id, closed_by_employee_id, close_reason)
    ON accesshub.privileged_access_requests TO "{app}";
"""  # noqa: S608


def upgrade() -> None:
    # The new foreign keys briefly lock `employees`: fail after 5 s instead of queueing behind a long
    # transaction (and making every later request queue behind this migration). Transaction-scoped.
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.execute(TABLE)
    op.execute(POLICIES)
    op.execute(_grants(_app_role()))


def downgrade() -> None:
    # The owner is subject to FORCEd RLS and would see no rows at all; switch FORCE off (same transaction) so
    # the emptiness check really covers every company. Any row -> exception -> the whole transaction is
    # rolled back.
    op.execute(
        """
        SET LOCAL lock_timeout = '5s';
        ALTER TABLE accesshub.privileged_access_requests NO FORCE ROW LEVEL SECURITY;
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM accesshub.privileged_access_requests) THEN
                RAISE EXCEPTION 'privileged_access_requests is not empty: refusing to drop its history'
                    USING ERRCODE = 'object_in_use';
            END IF;
        END $$;
        DROP TABLE accesshub.privileged_access_requests;
        DROP FUNCTION accesshub.enforce_privileged_access_rules();
        """
    )
