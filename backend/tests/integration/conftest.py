"""Integration fixtures that need the dedicated test database."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from sqlalchemy import Engine

from tests.support.database import TestDatabase, UnsafeTestDatabaseError, prepare_test_database, sync_engine
from tests.support.seed import SeededCompany, seed_company, seed_platform_admin


@dataclass(frozen=True)
class Tenants:
    acme: SeededCompany
    beta: SeededCompany
    platform_admin_sub: object


@pytest.fixture(scope="session")
def test_database() -> TestDatabase:
    """Fresh `accesshub_test` database for this test session (the dev database is never touched)."""
    try:
        return prepare_test_database()
    except UnsafeTestDatabaseError as exc:
        pytest.exit(str(exc), returncode=2)  # stop EVERYTHING, not just this test


@pytest.fixture(scope="session")
def superuser_engine(test_database: TestDatabase) -> Iterator[Engine]:
    """Superuser access to the TEST database only (bypasses RLS) - for seeding and verifying."""
    engine = sync_engine(test_database.superuser_url)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def tenants(superuser_engine: Engine) -> Tenants:
    """Two complete companies (every role and status) plus one platform admin."""
    with superuser_engine.begin() as conn:
        return Tenants(seed_company(conn, "acme"), seed_company(conn, "beta"), seed_platform_admin(conn))


@pytest.fixture(scope="session")
def keycloak_admin_api():
    from tests.support.keycloak_resources import bootstrap_admin_api, sweep

    api = bootstrap_admin_api()
    sweep(api)  # leftovers from earlier crashed runs
    yield api
    sweep(api)  # anything this session left behind


@pytest.fixture(scope="module")
def master():
    """Creates and deletes TEMPORARY realms (`aht-realm-<12 hex>` only; it refuses to delete any other)."""
    from tests.support.keycloak_resources import MasterAdmin

    admin = MasterAdmin()
    admin.sweep_test_realms()  # leftovers of a crashed earlier run
    yield admin
    admin.sweep_test_realms()


@pytest.fixture
def kc_resources(keycloak_admin_api):
    from tests.support.keycloak_resources import KeycloakTestResources

    resources = KeycloakTestResources(keycloak_admin_api)
    try:
        yield resources
    finally:
        resources.cleanup()  # runs even when the test fails
