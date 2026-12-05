"""Invitations and known passkeys, with Row-Level Security (Phase 3, step 3.1).

Creates the `invitations` table (one row per onboarding / passkey-reset invitation; only the SHA-256
hash of the secret token is stored) and the `known_passkeys` table (public passkey metadata only),
the hash-only lookup used by the public redeem endpoint, a trigger that makes single use a database
guarantee, and least-privilege grants. See docs/phase-3-design.md, sections 3 and 4.

Revision ID: 0003_invitations
Revises: 0002_tenant_schema_and_rls
Create Date: 2026-11-22
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from alembic import context, op

revision: str = "0003_invitations"
down_revision: str | None = "0002_tenant_schema_and_rls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _app_role() -> str:
    role = context.config.attributes["app_role"]
    if not ROLE_NAME.fullmatch(role):  # it is placed into SQL as an identifier, so validate it
        raise ValueError(f"Refusing unexpected runtime role name: {role!r}")
    return role


# --------------------------------------------------------------------------- helper function
# The public redeem endpoint has no access token, so the company is unknown. It sets the hex SHA-256
# of the presented token for ONE transaction; a policy then reveals only the row with that hash.
# '' (after SET LOCAL ends) -> NULL -> matches nothing. Malformed hex raises an error (fails closed).
FUNCTIONS = """
CREATE FUNCTION accesshub.current_invitation_hash() RETURNS bytea
    LANGUAGE sql STABLE
    AS $$ SELECT pg_catalog.decode(
              NULLIF(pg_catalog.current_setting('app.invitation_hash', true), ''), 'hex') $$;
"""

TABLES = """
CREATE TABLE accesshub.invitations (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id      uuid NOT NULL,
    employee_id     uuid NOT NULL,
    token_hash      bytea NOT NULL CHECK (octet_length(token_hash) = 32),   -- SHA-256, never the token
    sent_to_email   text NOT NULL CHECK (sent_to_email = lower(sent_to_email)
                                         AND char_length(sent_to_email) BETWEEN 3 AND 254),
    purpose         text NOT NULL CHECK (purpose IN ('onboarding', 'passkey_reset')),
    status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'redeemed', 'completed', 'expired', 'revoked')),
    created_by_sub  uuid NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    redeemed_at     timestamptz NULL,
    completed_at    timestamptz NULL,
    closed_at       timestamptz NULL,                                        -- expired or revoked
    CONSTRAINT invitations_token_hash_key UNIQUE (token_hash),
    -- An invitation can only be bound to an employee of the SAME company.
    CONSTRAINT invitations_employee_same_company_fkey
        FOREIGN KEY (company_id, employee_id) REFERENCES accesshub.employees (company_id, id),
    -- Decision D2: at most 30 minutes to redeem - enforced here as well as in the API.
    CONSTRAINT invitations_lifetime_at_most_30_minutes
        CHECK (expires_at > created_at AND expires_at <= created_at + interval '30 minutes'),
    -- The timestamps always agree with the status (the trigger below writes them).
    CONSTRAINT invitations_pending_has_no_outcome
        CHECK (status <> 'pending' OR (redeemed_at IS NULL AND completed_at IS NULL AND closed_at IS NULL)),
    CONSTRAINT invitations_redeemed_at_matches_status
        CHECK (status NOT IN ('redeemed', 'completed') OR redeemed_at IS NOT NULL),
    CONSTRAINT invitations_completed_at_matches_status
        CHECK ((status = 'completed') = (completed_at IS NOT NULL)),
    CONSTRAINT invitations_closed_at_matches_status
        CHECK ((status IN ('expired', 'revoked')) = (closed_at IS NOT NULL))
);
-- At most ONE open (pending or redeemed) invitation per employee: "resend" must close the old one first,
-- so an older link stops working immediately.
CREATE UNIQUE INDEX invitations_one_open_per_employee ON accesshub.invitations (employee_id)
    WHERE status IN ('pending', 'redeemed');
CREATE INDEX invitations_employee_history_idx
    ON accesshub.invitations (company_id, employee_id, created_at DESC);

-- Single use is guaranteed by the DATABASE, not only by the API: a used, expired or revoked invitation
-- can never become usable again, nothing but the status may change, and every timestamp comes from the
-- database clock. Applies to every role, including the table owner.
CREATE FUNCTION accesshub.enforce_invitation_rules() RETURNS trigger
    LANGUAGE plpgsql
    AS $$ BEGIN
        IF ROW(NEW.id, NEW.company_id, NEW.employee_id, NEW.token_hash, NEW.sent_to_email, NEW.purpose,
               NEW.created_by_sub, NEW.created_at, NEW.expires_at)
           IS DISTINCT FROM
           ROW(OLD.id, OLD.company_id, OLD.employee_id, OLD.token_hash, OLD.sent_to_email, OLD.purpose,
               OLD.created_by_sub, OLD.created_at, OLD.expires_at) THEN
            RAISE EXCEPTION 'only the status of an invitation may change' USING ERRCODE = 'check_violation';
        END IF;
        IF NOT ((OLD.status = 'pending'  AND NEW.status IN ('redeemed', 'expired', 'revoked'))
             OR (OLD.status = 'redeemed' AND NEW.status IN ('completed', 'expired', 'revoked'))) THEN
            RAISE EXCEPTION 'invitation status change % -> % is not allowed', OLD.status, NEW.status
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.status = 'redeemed' AND OLD.expires_at <= now() THEN
            RAISE EXCEPTION 'an expired invitation cannot be redeemed' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.status = 'completed' AND OLD.redeemed_at <= now() - interval '30 minutes' THEN
            RAISE EXCEPTION 'the activation window (30 minutes after redemption) has passed'
                USING ERRCODE = 'check_violation';
        END IF;
        NEW.redeemed_at  := CASE WHEN NEW.status = 'redeemed' THEN now() ELSE OLD.redeemed_at END;
        NEW.completed_at := CASE WHEN NEW.status = 'completed' THEN now() ELSE OLD.completed_at END;
        NEW.closed_at    := CASE WHEN NEW.status IN ('expired', 'revoked') THEN now() ELSE OLD.closed_at END;
        RETURN NEW;
    END $$;
CREATE TRIGGER invitations_status_rules
    BEFORE UPDATE ON accesshub.invitations
    FOR EACH ROW EXECUTE FUNCTION accesshub.enforce_invitation_rules();

-- Public metadata only (no keys, no secrets): lets AccessHub detect added passkeys and audit/notify changes
-- without giving the service account Keycloak's event-reading role. Keycloak stays the source of truth.
CREATE TABLE accesshub.known_passkeys (
    company_id      uuid NOT NULL,
    employee_id     uuid NOT NULL,
    credential_id   text NOT NULL CHECK (char_length(credential_id) BETWEEN 1 AND 255),  -- Keycloak's id
    label           text NULL CHECK (char_length(label) <= 100),
    first_seen_at   timestamptz NOT NULL DEFAULT now(),
    removed_at      timestamptz NULL,
    PRIMARY KEY (employee_id, credential_id),
    CONSTRAINT known_passkeys_employee_same_company_fkey
        FOREIGN KEY (company_id, employee_id) REFERENCES accesshub.employees (company_id, id)
);
"""

# --------------------------------------------------------------------------- row-level security
POLICIES = """
ALTER TABLE accesshub.invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE accesshub.invitations FORCE ROW LEVEL SECURITY;
-- The redeemer may READ only the one row whose hash they presented; never list, never write.
CREATE POLICY invitations_by_hash ON accesshub.invitations FOR SELECT
    USING (token_hash = accesshub.current_invitation_hash());
CREATE POLICY invitations_tenant ON accesshub.invitations FOR ALL
    USING (company_id = accesshub.current_company_id())
    WITH CHECK (company_id = accesshub.current_company_id());

ALTER TABLE accesshub.known_passkeys ENABLE ROW LEVEL SECURITY;
ALTER TABLE accesshub.known_passkeys FORCE ROW LEVEL SECURITY;
CREATE POLICY known_passkeys_tenant ON accesshub.known_passkeys FOR ALL
    USING (company_id = accesshub.current_company_id())
    WITH CHECK (company_id = accesshub.current_company_id());
"""


def _grants(app: str) -> str:
    # `app` is an identifier (SQL cannot bind identifiers) and was validated by ROLE_NAME in _app_role().
    return f"""
GRANT SELECT ON accesshub.invitations TO "{app}";
-- Every invitation starts 'pending' and every timestamp comes from the database clock,
-- so the API is not allowed to supply status, created_at or any outcome timestamp.
GRANT INSERT (id, company_id, employee_id, token_hash, sent_to_email, purpose, created_by_sub, expires_at)
    ON accesshub.invitations TO "{app}";
-- Only the status changes (the trigger writes the matching timestamp). No DELETE: history is kept.
GRANT UPDATE (status) ON accesshub.invitations TO "{app}";

GRANT SELECT ON accesshub.known_passkeys TO "{app}";
GRANT INSERT (company_id, employee_id, credential_id, label) ON accesshub.known_passkeys TO "{app}";
GRANT UPDATE (label, removed_at) ON accesshub.known_passkeys TO "{app}";

REVOKE ALL ON FUNCTION accesshub.current_invitation_hash(), accesshub.enforce_invitation_rules() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION accesshub.current_invitation_hash() TO "{app}";
"""  # noqa: S608


def upgrade() -> None:
    op.execute(FUNCTIONS)
    op.execute(TABLES)
    op.execute(POLICIES)
    op.execute(_grants(_app_role()))


def downgrade() -> None:
    # Removes Phase 3 tables only (their rows, policies and trigger go with them); Phase 2 is untouched.
    op.execute(
        """
        DROP TABLE accesshub.known_passkeys;
        DROP TABLE accesshub.invitations;
        DROP FUNCTION accesshub.enforce_invitation_rules();
        DROP FUNCTION accesshub.current_invitation_hash();
        """
    )
