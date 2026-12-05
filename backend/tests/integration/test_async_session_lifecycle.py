"""The async engine must never let transaction-scoped state survive into the next request.

These tests only use session variables (no data or schema changes). Each test checks that the
SAME physical connection was reused (pg_backend_pid), so a pass cannot come from a fresh connection.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text

from app.core.config import Settings
from app.db.session import build_engine, build_session_factory

pytestmark = [pytest.mark.integration, pytest.mark.anyio]

SET_LOCAL = text("SELECT set_config('app.company_id', :value, true)")
READ = text("SELECT pg_backend_pid(), current_setting('app.company_id', true)")
ACME = "11111111-1111-1111-1111-111111111111"


@pytest.fixture
async def session_factory():
    engine = build_engine(Settings())
    try:
        yield build_session_factory(engine)
    finally:
        await engine.dispose()


async def _read(factory) -> tuple[int, str | None]:
    async with factory() as session:
        pid, value = (await session.execute(READ)).one()
    return pid, value


async def test_context_is_visible_inside_its_transaction(session_factory) -> None:
    async with session_factory() as session, session.begin():
        await session.execute(SET_LOCAL, {"value": ACME})
        _, value = (await session.execute(READ)).one()

    assert value == ACME


async def test_context_is_gone_after_commit_on_the_same_connection(session_factory) -> None:
    async with session_factory() as session, session.begin():
        await session.execute(SET_LOCAL, {"value": ACME})
        pid_during, _ = (await session.execute(READ)).one()

    pid_after, value_after = await _read(session_factory)

    assert pid_after == pid_during, "test must reuse the same pooled connection"
    assert value_after in ("", None)


async def test_context_is_gone_after_an_error_on_the_same_connection(session_factory) -> None:
    pid_during = None
    with pytest.raises(RuntimeError):
        async with session_factory() as session, session.begin():
            await session.execute(SET_LOCAL, {"value": ACME})
            pid_during, _ = (await session.execute(READ)).one()
            raise RuntimeError("simulated failure in the middle of a request")

    pid_after, value_after = await _read(session_factory)

    assert pid_after == pid_during
    assert value_after in ("", None)


async def test_unfinished_transaction_is_rolled_back_when_session_closes(session_factory) -> None:
    # Simulates a request that forgot to commit or roll back.
    async with session_factory() as session:
        await session.execute(SET_LOCAL, {"value": ACME})
        pid_during, _ = (await session.execute(READ)).one()

    pid_after, value_after = await _read(session_factory)

    assert pid_after == pid_during
    assert value_after in ("", None)


async def test_loaded_values_stay_readable_after_commit(session_factory) -> None:
    # expire_on_commit=False: no hidden re-query after COMMIT (which would run without context).
    assert session_factory.kw["expire_on_commit"] is False
