"""Integration tests against the running Docker stack.

Start the stack first:   docker compose up -d   and   docker compose run --rm migrate
Run:                     pytest -m integration
"""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError, ProgrammingError

from app.core.config import PROJECT_ROOT_ENV_FILE, MigrationSettings, Settings
from app.main import create_app

pytestmark = pytest.mark.integration


class _InfraSecrets(BaseSettings):
    """Test-only access to infrastructure secrets in .env. The API itself never loads these."""

    model_config = SettingsConfigDict(env_file=PROJECT_ROOT_ENV_FILE, extra="ignore")

    keycloak_db_password: SecretStr
    kc_bootstrap_admin_username: str
    kc_bootstrap_admin_password: SecretStr


@pytest.fixture(scope="module")
def settings() -> Settings:
    return Settings()


@pytest.fixture(scope="module")
def infra() -> _InfraSecrets:
    return _InfraSecrets()  # type: ignore[call-arg]


def _connect(url: URL):
    return create_engine(url, connect_args={"connect_timeout": 3}).connect()


# ----------------------------------------------------------------- API + database


def test_ready_with_real_database(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        response = client.get("/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"database": "ok"}}


def test_app_role_is_least_privileged(settings: Settings) -> None:
    with _connect(settings.database_url()) as conn:
        row = conn.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole "
                "FROM pg_roles WHERE rolname = current_user"
            )
        ).one()

    assert tuple(row) == (False, False, False, False)


@pytest.mark.parametrize("schema", ["accesshub", "public"])
def test_app_role_cannot_create_tables(settings: Settings, schema: str) -> None:
    statement = text(f"CREATE TABLE {schema}.should_not_exist (id int)")  # noqa: S608 - fixed test values
    with _connect(settings.database_url()) as conn:
        with pytest.raises(ProgrammingError, match="permission denied"):
            conn.execute(statement)


def test_app_role_cannot_open_keycloak_database(settings: Settings) -> None:
    url = settings.database_url().set(database="keycloak")

    with pytest.raises(OperationalError, match="permission denied"):
        _connect(url)


def test_keycloak_role_cannot_open_accesshub_database(settings: Settings, infra: _InfraSecrets) -> None:
    url = settings.database_url().set(
        username="keycloak", password=infra.keycloak_db_password.get_secret_value()
    )

    with pytest.raises(OperationalError, match="permission denied"):
        _connect(url)


def test_migrations_are_applied() -> None:
    from pathlib import Path

    from alembic.config import Config
    from alembic.script import ScriptDirectory

    alembic_ini = Path(__file__).resolve().parents[2] / "alembic.ini"
    head = ScriptDirectory.from_config(Config(str(alembic_ini))).get_current_head()
    with _connect(MigrationSettings().database_url()) as conn:
        version = conn.execute(text("SELECT version_num FROM accesshub.alembic_version")).scalar_one()

    assert version == head, "dev database is not at the latest migration: run docker compose run --rm migrate"


# ----------------------------------------------------------------- Keycloak


def test_keycloak_discovery_document(settings: Settings) -> None:
    response = httpx.get(f"{settings.keycloak_issuer}/.well-known/openid-configuration", timeout=10)
    response.raise_for_status()
    discovery = response.json()

    # The issuer must be the PUBLIC URL, the same value every token's "iss" claim will carry.
    assert discovery["issuer"] == "http://localhost:8080/realms/accesshub"
    assert "S256" in discovery["code_challenge_methods_supported"]
    assert "code" in discovery["response_types_supported"]


def test_live_realm_matches_secure_baseline(settings: Settings, infra: _InfraSecrets) -> None:
    # Test-only use of the bootstrap admin to read the realm's live configuration.
    token = httpx.post(
        f"{settings.keycloak_public_url}/realms/master/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": infra.kc_bootstrap_admin_username,
            "password": infra.kc_bootstrap_admin_password.get_secret_value(),
        },
        timeout=10,
    )
    token.raise_for_status()
    realm = httpx.get(
        f"{settings.keycloak_public_url}/admin/realms/{settings.keycloak_realm}",
        headers={"Authorization": f"Bearer {token.json()['access_token']}"},
        timeout=10,
    )
    realm.raise_for_status()
    live = realm.json()

    assert live["registrationAllowed"] is False
    assert live["resetPasswordAllowed"] is False
    assert live["bruteForceProtected"] is True
    assert live["organizationsEnabled"] is True
    assert live["sslRequired"] == "external"
    assert live["accessTokenLifespan"] == 300
