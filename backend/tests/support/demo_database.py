"""The Phase 7 live demo's OWN disposable database (tests/live_demo.py --phase7): one per demo run, with a unique random
name, created with the same lock-down as the test database, migrated to the latest revision, and dropped again when the
demo stops. The Phase 5 and Phase 6 demos keep using `accesshub_test` (tests/support/database.py) - unchanged.

Safety rails (the same ideas as for `accesshub_test` in tests/support/database.py):
* The name is generated HERE and must match DEMO_DATABASE (`accesshub_demo_` + 12 hex digits). It is checked before
  CREATE and again immediately before DROP. `accesshub`, `accesshub_test`, `keycloak` and `postgres` can never match.
* The server must be the local AccessHub Docker port (127.0.0.1:5433).
* CREATE refuses a database that already exists: a demo database is never reused or overwritten.
* DROP is never forced: it does not end anybody's session. If a session is still connected, the drop fails and is
  reported (the launcher's `--cleanup` can try again later).
"""

from __future__ import annotations

import re
import secrets
import time
from collections.abc import Callable

import psycopg
from alembic.config import Config
from alembic.script import ScriptDirectory
from psycopg import sql
from sqlalchemy import URL

from app.core.config import MigrationSettings, Settings
from tests.support.database import (
    ALLOWED_HOSTS,
    BACKEND_DIR,
    EXPECTED_PORT,
    LOOPBACK,
    TEST_DATABASE,
    TestDatabase,
    UnsafeTestDatabaseError,
    _migrate,
    _role,
    _superuser_conninfo,
    _SuperuserSecret,
)

DEMO_DATABASE = re.compile(r"accesshub_demo_[0-9a-f]{12}")
DROP_WAIT_SECONDS = 20  # a stopped API's connections close within moments; never longer than this


def new_demo_database_name() -> str:
    return f"accesshub_demo_{secrets.token_hex(6)}"


def assert_safe_demo_database(*, database: str, host: str, port: int, dev_database: str) -> None:
    problems: list[str] = []
    if not DEMO_DATABASE.fullmatch(database):
        problems.append(f"target database is {database!r}, expected accesshub_demo_<12 hex>")
    if database in (dev_database, TEST_DATABASE):
        problems.append("the target is the development or the shared test database")
    if host not in ALLOWED_HOSTS:
        problems.append(f"database host {host!r} is not local")
    if port != EXPECTED_PORT:
        problems.append(f"database port {port} is not the AccessHub Docker port {EXPECTED_PORT}")
    if problems:
        raise UnsafeTestDatabaseError("Refusing to touch a demo database: " + "; ".join(problems))


def head_revision() -> str:
    """The latest migration in this repository (the API code expects exactly this one)."""
    return ScriptDirectory.from_config(Config(str(BACKEND_DIR / "alembic.ini"))).get_current_head() or ""


def create_demo_database(name: str, *, created: Callable[[], None]) -> TestDatabase:
    """CREATE `name` (refused if it exists), lock it down exactly like the test database, migrate it to the latest
    revision. `created` is called as soon as the database exists - and only then - so the caller drops only a database
    this run made (with drop_demo_database()), even if a later step here fails."""
    configured = Settings()
    dev = configured.model_copy(update={"db_host": LOOPBACK})  # same machine and port, IPv4 explicitly
    migration = MigrationSettings().model_copy(update={"db_host": LOOPBACK})
    app_role, owner_role = _role(dev.db_app_user), _role(migration.db_owner_user)
    assert_safe_demo_database(
        database=name, host=dev.db_host, port=dev.db_port, dev_database=configured.db_name
    )

    with psycopg.connect(_superuser_conninfo(dev, "postgres"), autocommit=True) as admin:
        assert_safe_demo_database(
            database=name, host=dev.db_host, port=dev.db_port, dev_database=configured.db_name
        )
        db = sql.Identifier(name)
        # No IF NOT EXISTS: an existing database is an error, never reused.
        admin.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(db, sql.Identifier(owner_role)))
        created()
        admin.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(db))
        admin.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(db, sql.Identifier(app_role)))
        for role in (owner_role, app_role):
            admin.execute(
                sql.SQL("ALTER ROLE {} IN DATABASE {} SET search_path = accesshub").format(
                    sql.Identifier(role), db
                )
            )

    with psycopg.connect(_superuser_conninfo(dev, name), autocommit=True) as demo_db:
        demo_db.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        demo_db.execute(
            sql.SQL("CREATE SCHEMA accesshub AUTHORIZATION {}").format(sql.Identifier(owner_role))
        )
        demo_db.execute(sql.SQL("GRANT USAGE ON SCHEMA accesshub TO {}").format(sql.Identifier(app_role)))

    owner_url = migration.database_url().set(database=name)
    _migrate(owner_url, app_role)

    superuser_password = _SuperuserSecret().postgres_superuser_password  # type: ignore[call-arg]
    superuser_url = URL.create(
        "postgresql+psycopg",
        username="postgres",
        password=superuser_password.get_secret_value(),
        host=dev.db_host,
        port=dev.db_port,
        database=name,
        query={"connect_timeout": "5"},
    )
    return TestDatabase(
        app_settings=dev.model_copy(update={"db_name": name}),
        owner_url=owner_url,
        superuser_url=superuser_url,
    )


def demo_database_exists(name: str) -> bool:
    configured = Settings()
    dev = configured.model_copy(update={"db_host": LOOPBACK})
    with psycopg.connect(_superuser_conninfo(dev, "postgres"), autocommit=True) as admin:
        found = admin.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone()
    return found is not None


def drop_demo_database(name: str) -> None:
    """DROP `name` - only a demo database, never forced. Waits up to DROP_WAIT_SECONDS for the stopped API's
    connections to close; if one is still there, the error is raised (and reported by the caller)."""
    configured = Settings()
    dev = configured.model_copy(update={"db_host": LOOPBACK})
    assert_safe_demo_database(
        database=name, host=dev.db_host, port=dev.db_port, dev_database=configured.db_name
    )
    deadline = time.monotonic() + DROP_WAIT_SECONDS
    with psycopg.connect(_superuser_conninfo(dev, "postgres"), autocommit=True) as admin:
        while True:
            # Again immediately before the only destructive statement of the demo.
            assert_safe_demo_database(
                database=name, host=dev.db_host, port=dev.db_port, dev_database=configured.db_name
            )
            try:
                admin.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(name)))
                return
            except psycopg.errors.ObjectInUse:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.5)
