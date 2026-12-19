"""Shared test fixtures."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Iterator
from pathlib import Path

if sys.platform == "win32":
    # psycopg's async mode cannot run on Windows' default Proactor event loop (ADR-0013).
    # The API container runs on Linux, where this does not apply.
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.main import create_app

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def make_settings(**overrides: object) -> Settings:
    """Settings for unit tests: ignore the real .env and point the DB at a closed port."""
    values: dict[str, object] = {
        "environment": "test",
        "db_host": "127.0.0.1",
        "db_port": 1,  # nothing listens here -> the database is "down"
        "db_app_password": SecretStr("unit-test-placeholder"),
        "keycloak_client_secret": SecretStr("unit-test-placeholder"),
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    # The context manager runs the app's startup/shutdown (lifespan) hooks.
    with TestClient(create_app(settings)) as test_client:
        yield test_client
