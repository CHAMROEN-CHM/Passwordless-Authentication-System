"""One database session per request (docs/phase-2-design.md, section 3)."""

from __future__ import annotations

from collections.abc import AsyncIterator

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Yield the request's session. Anything not explicitly committed is rolled back at the end,
    which also ends the transaction-scoped tenant context."""
    async with request.app.state.session_factory() as session:
        try:
            yield session
        finally:
            if session.in_transaction():
                await session.rollback()
