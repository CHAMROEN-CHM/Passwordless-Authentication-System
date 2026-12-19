"""Helpers for migration tests that move the SHARED test database (`accesshub_test`) down and back up."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, text

_EXISTS = text("SELECT to_regclass('accesshub.privileged_access_requests') IS NOT NULL")


@contextmanager
def stashed_access_requests(superuser_engine: Engine) -> Iterator[None]:
    """Migration 0007's downgrade refuses while `privileged_access_requests` holds any row (they are history),
    and every seeded company has one. Take them out (exactly, as JSON), let the test go below 0007, and put
    them back unchanged once the test has returned to the head revision."""
    with superuser_engine.begin() as su:
        rows = su.execute(
            text(
                "SELECT coalesce(json_agg(t), '[]'::json)::text FROM accesshub.privileged_access_requests t"
            )
        ).scalar_one()
        su.execute(text("DELETE FROM accesshub.privileged_access_requests"))
    try:
        yield
    finally:
        with superuser_engine.begin() as su:
            if su.execute(_EXISTS).scalar_one():  # the test returned to a revision that has the table
                su.execute(
                    text(
                        "INSERT INTO accesshub.privileged_access_requests SELECT * FROM"
                        " json_populate_recordset(NULL::accesshub.privileged_access_requests, CAST(:rows AS json))"
                    ),
                    {"rows": rows},
                )
