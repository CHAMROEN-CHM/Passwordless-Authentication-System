"""Shared rate-limit storage for the public redeem endpoint (Phase 3, step 3.3; decision D7).

One row per ALLOWED attempt: (bucket, hit_at). The API counts the rows of a bucket inside the window
while holding a per-bucket advisory lock, so the limit is exact even with several workers or containers.
Rows hold no tenant data - only "invitation_redeem:<client network>" - and are deleted once they fall
out of the window. See docs/phase-3-design.md, section 9.

Revision ID: 0004_rate_limits
Revises: 0003_invitations
Create Date: 2026-11-22
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from alembic import context, op

revision: str = "0004_rate_limits"
down_revision: str | None = "0003_invitations"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _app_role() -> str:
    role = context.config.attributes["app_role"]
    if not ROLE_NAME.fullmatch(role):  # it is placed into SQL as an identifier, so validate it
        raise ValueError(f"Refusing unexpected runtime role name: {role!r}")
    return role


SCHEMA = """
CREATE TABLE accesshub.rate_limit_hits (
    bucket  text NOT NULL CHECK (char_length(bucket) BETWEEN 1 AND 100),
    hit_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX rate_limit_hits_bucket_time_idx ON accesshub.rate_limit_hits (bucket, hit_at);
CREATE INDEX rate_limit_hits_time_idx ON accesshub.rate_limit_hits (hit_at);

-- Every AccessHub table has forced RLS. This one holds no company data, so the policy is open on purpose.
ALTER TABLE accesshub.rate_limit_hits ENABLE ROW LEVEL SECURITY;
ALTER TABLE accesshub.rate_limit_hits FORCE ROW LEVEL SECURITY;
CREATE POLICY rate_limit_hits_service ON accesshub.rate_limit_hits FOR ALL USING (true) WITH CHECK (true);
"""


def _grants(app: str) -> str:
    # `app` is an identifier (SQL cannot bind identifiers) and was validated by ROLE_NAME in _app_role().
    return f"""
GRANT SELECT, DELETE ON accesshub.rate_limit_hits TO "{app}";
GRANT INSERT (bucket) ON accesshub.rate_limit_hits TO "{app}";   -- hit_at is always the database clock
"""  # noqa: S608


def upgrade() -> None:
    op.execute(SCHEMA)
    op.execute(_grants(_app_role()))


def downgrade() -> None:
    op.execute("DROP TABLE accesshub.rate_limit_hits;")
