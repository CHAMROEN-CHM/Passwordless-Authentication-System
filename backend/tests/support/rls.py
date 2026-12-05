"""Helpers for raw-SQL Row-Level Security tests (run as the real runtime role, no FastAPI code)."""

from __future__ import annotations

import uuid

from sqlalchemy import Connection, text
from sqlalchemy.exc import DataError, IntegrityError, ProgrammingError

RLS_VIOLATION = "row-level security policy"
PERMISSION_DENIED = "permission denied"


def use_context(
    conn: Connection,
    *,
    company: uuid.UUID | None = None,
    sub: uuid.UUID | None = None,
    invitation_hash: bytes | None = None,
) -> None:
    """Set the transaction-scoped context exactly like the API does (set_config(..., true) = SET LOCAL)."""
    if company is not None:
        conn.execute(text("SELECT set_config('app.company_id', :v, true)"), {"v": str(company)})
    if sub is not None:
        conn.execute(text("SELECT set_config('app.user_sub', :v, true)"), {"v": str(sub)})
    if invitation_hash is not None:
        conn.execute(text("SELECT set_config('app.invitation_hash', :v, true)"), {"v": invitation_hash.hex()})


def attempt(conn: Connection, statement: str, params: dict | None = None) -> Exception | int:
    """Run one statement inside a savepoint; return the error, or the affected row count."""
    savepoint = conn.begin_nested()
    try:
        result = conn.execute(text(statement), params or {})
    except (ProgrammingError, IntegrityError, DataError) as exc:
        savepoint.rollback()
        return exc
    savepoint.rollback()  # never keep changes, even "successful" ones
    return result.rowcount


def count(conn: Connection, sql: str, params: dict | None = None) -> int:
    return conn.execute(text(sql), params or {}).scalar_one()
