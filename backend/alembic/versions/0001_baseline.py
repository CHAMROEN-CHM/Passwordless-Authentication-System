"""Baseline: start the migration history.

The schema "accesshub" and the database roles are created by the Postgres init script.
Phase 2 adds the first tables (with explicit grants and Row-Level Security) on top of this.

Revision ID: 0001_baseline
Revises:
Create Date: 2026-11-20
"""

from __future__ import annotations

from collections.abc import Sequence

revision: str = "0001_baseline"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
