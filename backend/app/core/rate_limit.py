"""Sliding-window rate limiter stored in PostgreSQL (decision D7: 10 attempts / minute / client address).

Why PostgreSQL and not memory: it is the one store every API worker and container shares, so the limit
cannot be multiplied by adding workers, and it survives restarts.

How (one short transaction per attempt, committed BEFORE the attempt is processed, so failed attempts
count too):
1. `pg_advisory_xact_lock(hash(bucket))` - concurrent attempts for the same bucket queue up here, so
   "count, then insert" is exact (no two requests can both see 9 and both get the 10th slot).
2. A single cleaner (guarded by `pg_try_advisory_xact_lock`) deletes rows that left the window. Request
   transactions never lock existing rows, so this cannot deadlock with them.
3. Count this bucket's rows inside the window; at the limit -> refuse (nothing is written, so a flood of
   refused requests cannot grow the table).
4. Otherwise insert one row (its time comes from the database clock).
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import delete, func, insert, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models import rate_limit_hits as hits

# Arbitrary fixed key for the cleaner lock (bucket locks use hashtextextended(bucket)).
_CLEANER_LOCK_KEY = 7_340_033_001


async def take_slot(
    session_factory: async_sessionmaker[AsyncSession], bucket: str, *, limit: int, window: timedelta
) -> bool:
    """True if this attempt is allowed (and counted); False if the bucket is at its limit."""
    async with session_factory() as session, session.begin():
        await session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:b, 0))"), {"b": bucket})
        if await session.scalar(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _CLEANER_LOCK_KEY}):
            await session.execute(delete(hits).where(hits.c.hit_at <= func.now() - window))
        used = await session.scalar(
            select(func.count())
            .select_from(hits)
            .where(hits.c.bucket == bucket, hits.c.hit_at > func.now() - window)
        )
        if used >= limit:
            return False
        await session.execute(insert(hits).values(bucket=bucket))
        return True
