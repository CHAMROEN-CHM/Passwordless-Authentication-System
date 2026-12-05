"""The PostgreSQL-backed rate limiter, run as the API's own database role against accesshub_test."""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import text

from app.core.rate_limit import take_slot
from app.db.session import build_engine, build_session_factory

pytestmark = [pytest.mark.integration, pytest.mark.anyio]


@pytest.fixture
async def session_factory(test_database):
    engine = build_engine(test_database.app_settings)
    yield build_session_factory(engine)
    await engine.dispose()


def bucket() -> str:
    return f"test:{uuid.uuid4().hex}"


async def stored(session_factory, name: str) -> int:
    async with session_factory() as session:
        query = text("SELECT count(*) FROM accesshub.rate_limit_hits WHERE bucket = :b")
        return await session.scalar(query, {"b": name})


async def test_the_limit_is_exact_and_buckets_are_independent(session_factory) -> None:
    mine, other = bucket(), bucket()

    results = [
        await take_slot(session_factory, mine, limit=10, window=timedelta(seconds=60)) for _ in range(12)
    ]

    assert results == [True] * 10 + [False, False]
    assert await take_slot(session_factory, other, limit=10, window=timedelta(seconds=60)) is True


async def test_refused_attempts_are_not_stored(session_factory) -> None:
    name = bucket()
    for _ in range(25):
        await take_slot(session_factory, name, limit=3, window=timedelta(seconds=60))

    assert await stored(session_factory, name) == 3  # a flood cannot grow the table


async def test_the_window_slides_and_capacity_comes_back(session_factory) -> None:
    name, window = bucket(), timedelta(seconds=1)
    assert [await take_slot(session_factory, name, limit=2, window=window) for _ in range(3)] == [
        True,
        True,
        False,
    ]

    time.sleep(1.2)

    assert await take_slot(session_factory, name, limit=2, window=window) is True


async def test_expired_rows_are_cleaned_up(session_factory) -> None:
    name, window = bucket(), timedelta(seconds=1)
    await take_slot(session_factory, name, limit=5, window=window)
    time.sleep(1.2)

    await take_slot(session_factory, bucket(), limit=5, window=window)  # any call may clean

    assert await stored(session_factory, name) == 0


async def test_concurrent_attempts_never_exceed_the_limit(session_factory) -> None:
    # Several rounds make a missing lock show up reliably (a race does not lose every time).
    for _ in range(5):
        name = bucket()

        results = await asyncio.gather(
            *(take_slot(session_factory, name, limit=10, window=timedelta(seconds=60)) for _ in range(30))
        )

        assert results.count(True) == 10  # exactly: the per-bucket advisory lock serializes count + insert
        assert await stored(session_factory, name) == 10


async def test_the_api_role_cannot_backdate_or_rewrite_hits(session_factory) -> None:
    async with session_factory() as session:
        for statement in (
            "INSERT INTO accesshub.rate_limit_hits (bucket, hit_at) VALUES ('x', now() - interval '1 hour')",
            "UPDATE accesshub.rate_limit_hits SET hit_at = now() - interval '1 hour'",
        ):
            with pytest.raises(Exception, match="permission denied"):
                await session.execute(text(statement))
            await session.rollback()
