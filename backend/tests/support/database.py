"""Test-database safety rails and helpers (docs/phase-2-design.md, section 8).

Rules:
* The test database name is a CONSTANT in code. It is never read from the environment, so it
  cannot be misconfigured to point at the development database.
* assert_safe_test_database() runs before any connection AND again immediately before DROP.
* The only database ever dropped is TEST_DATABASE; the dev database is never written by tests.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import psycopg
from alembic import command
from alembic.config import Config
from psycopg import sql
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL, create_engine, pool

from app.core.config import PROJECT_ROOT_ENV_FILE, MigrationSettings, Settings

TEST_DATABASE = "accesshub_test"
ALLOWED_HOSTS = frozenset({"localhost", "127.0.0.1"})
EXPECTED_PORT = 5433
# Test connections use the IPv4 loopback explicitly: on Windows "localhost" resolves to IPv6 ::1
# first, Docker publishes the port on IPv4 only, and each refused ::1 attempt costs ~2 seconds.
LOOPBACK = "127.0.0.1"
BACKEND_DIR = Path(__file__).resolve().parents[2]
ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


class UnsafeTestDatabaseError(RuntimeError):
    """The configuration could make tests touch something other than the local test database."""


def assert_safe_test_database(*, database: str, host: str, port: int, dev_database: str) -> None:
    problems: list[str] = []
    if database != TEST_DATABASE:
        problems.append(f"target database is {database!r}, expected exactly {TEST_DATABASE!r}")
    if dev_database == TEST_DATABASE:
        problems.append("the development database is configured with the test database's name")
    if host not in ALLOWED_HOSTS:
        problems.append(f"database host {host!r} is not local")
    if port != EXPECTED_PORT:
        problems.append(f"database port {port} is not the AccessHub Docker port {EXPECTED_PORT}")
    if problems:
        raise UnsafeTestDatabaseError("Refusing to run database tests: " + "; ".join(problems))


class _SuperuserSecret(BaseSettings):
    """Test-only: the local Postgres superuser password from .env. The API never loads this."""

    model_config = SettingsConfigDict(env_file=PROJECT_ROOT_ENV_FILE, extra="ignore")
    postgres_superuser_password: SecretStr


@dataclass(frozen=True)
class TestDatabase:
    __test__ = False  # a helper, not a pytest test class

    app_settings: Settings  # runtime role, pointed at TEST_DATABASE
    owner_url: URL
    superuser_url: URL


def _role(name: str) -> str:
    if not ROLE_NAME.fullmatch(name):
        raise UnsafeTestDatabaseError(f"unexpected role name {name!r}")
    return name


def _superuser_conninfo(dev: Settings, database: str) -> str:
    password = _SuperuserSecret().postgres_superuser_password.get_secret_value()  # type: ignore[call-arg]
    return psycopg.conninfo.make_conninfo(
        host=dev.db_host,
        port=dev.db_port,
        dbname=database,
        user="postgres",
        password=password,
        connect_timeout=5,
    )


def sync_engine(url: URL):
    """Engine for test fixtures: no pooling, and always a connect timeout."""
    return create_engine(url, poolclass=pool.NullPool, connect_args={"connect_timeout": 5})


def prepare_test_database() -> TestDatabase:
    """Drop and recreate TEST_DATABASE with the same lock-down as the dev database, then migrate."""
    configured = Settings()
    assert_safe_test_database(
        database=TEST_DATABASE,
        host=configured.db_host,
        port=configured.db_port,
        dev_database=configured.db_name,
    )
    dev = configured.model_copy(update={"db_host": LOOPBACK})  # same machine and port, IPv4 explicitly
    migration = MigrationSettings().model_copy(update={"db_host": LOOPBACK})
    app_role, owner_role = _role(dev.db_app_user), _role(migration.db_owner_user)
    assert_safe_test_database(
        database=TEST_DATABASE, host=dev.db_host, port=dev.db_port, dev_database=dev.db_name
    )

    with psycopg.connect(_superuser_conninfo(dev, "postgres"), autocommit=True) as admin:
        # Second check, immediately before the only destructive statement in the test suite.
        assert_safe_test_database(
            database=TEST_DATABASE, host=dev.db_host, port=dev.db_port, dev_database=dev.db_name
        )
        db = sql.Identifier(TEST_DATABASE)
        admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(db))
        admin.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(db, sql.Identifier(owner_role)))
        admin.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(db))
        admin.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(db, sql.Identifier(app_role)))
        for role in (owner_role, app_role):
            admin.execute(
                sql.SQL("ALTER ROLE {} IN DATABASE {} SET search_path = accesshub").format(
                    sql.Identifier(role), db
                )
            )

    with psycopg.connect(_superuser_conninfo(dev, TEST_DATABASE), autocommit=True) as test_db:
        test_db.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        test_db.execute(
            sql.SQL("CREATE SCHEMA accesshub AUTHORIZATION {}").format(sql.Identifier(owner_role))
        )
        test_db.execute(sql.SQL("GRANT USAGE ON SCHEMA accesshub TO {}").format(sql.Identifier(app_role)))

    owner_url = migration.database_url().set(database=TEST_DATABASE)
    _migrate(owner_url, app_role)

    superuser_password = _SuperuserSecret().postgres_superuser_password  # type: ignore[call-arg]
    superuser_url = URL.create(
        "postgresql+psycopg",
        username="postgres",
        password=superuser_password.get_secret_value(),
        host=dev.db_host,
        port=dev.db_port,
        database=TEST_DATABASE,
        query={"connect_timeout": "5"},
    )
    return TestDatabase(
        app_settings=dev.model_copy(update={"db_name": TEST_DATABASE}),
        owner_url=owner_url,
        superuser_url=superuser_url,
    )


def _migrate(owner_url: URL, app_role: str) -> None:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    engine = sync_engine(owner_url)
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        config.attributes["app_role"] = app_role
        command.upgrade(config, "head")
    engine.dispose()
