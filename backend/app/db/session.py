"""Database engine (connection pool) and session factory.

The request path is asynchronous (ADR-0013): SQLAlchemy's AsyncEngine with the psycopg 3 driver.
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import Settings


def build_engine(settings: Settings) -> AsyncEngine:
    """Create the connection pool. No connection is opened until the first query."""
    return create_async_engine(
        settings.database_url(),
        pool_pre_ping=True,  # detect dead connections before using them
        pool_size=5,
        max_overflow=5,
        # When a connection goes back to the pool, roll back anything unfinished. Together with
        # transaction-scoped tenant context (SET LOCAL) this guarantees no request inherits
        # another request's state. "rollback" is SQLAlchemy's default; it is stated explicitly
        # because tenant isolation depends on it.
        pool_reset_on_return="rollback",
        connect_args={
            "connect_timeout": 3,  # fail fast instead of hanging requests
            "application_name": "accesshub-api",  # visible in pg_stat_activity
        },
    )


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Sessions for the request path.

    expire_on_commit=False: objects loaded during a request stay readable after COMMIT. Without it,
    touching an attribute after COMMIT would trigger a new query - in a new transaction that no
    longer has the tenant context set, so it would (correctly, but confusingly) see nothing.
    """
    return async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
