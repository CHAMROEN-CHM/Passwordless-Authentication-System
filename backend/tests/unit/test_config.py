"""Configuration must fail fast and must never reveal secrets."""

from __future__ import annotations

import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import MigrationSettings, Settings
from tests.conftest import make_settings


def test_api_refuses_to_start_without_db_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ACCESSHUB_DB_APP_PASSWORD", raising=False)

    with pytest.raises(ValidationError, match="db_app_password"):
        Settings(_env_file=None)  # type: ignore[call-arg]


def test_migrations_refuse_to_run_without_owner_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ACCESSHUB_DB_OWNER_PASSWORD", raising=False)

    with pytest.raises(ValidationError, match="db_owner_password"):
        MigrationSettings(_env_file=None)  # type: ignore[call-arg]


def test_secret_is_hidden_in_repr_str_and_database_url() -> None:
    secret = "do-not-print-me-123"
    settings = make_settings(db_app_password=SecretStr(secret))

    assert secret not in repr(settings)
    assert secret not in str(settings)
    assert secret not in str(settings.database_url())  # SQLAlchemy masks it as ***
    # ...but the real value is still available to the driver when connecting.
    assert settings.database_url().password == secret


def test_api_settings_do_not_know_the_owner_password() -> None:
    assert "db_owner_password" not in Settings.model_fields


@pytest.mark.parametrize(
    "origins",
    [["*"], ["https://*.example.com"], ["localhost:5173"], ["javascript:alert(1)"]],
)
def test_unsafe_cors_origins_are_rejected(origins: list[str]) -> None:
    with pytest.raises(ValidationError):
        make_settings(cors_origins=origins)


def test_production_requires_https() -> None:
    with pytest.raises(ValidationError, match="https"):
        make_settings(environment="production")  # defaults are http://localhost

    production = make_settings(**PRODUCTION)
    assert production.docs_enabled is False


PRODUCTION = {
    "environment": "production",
    "cors_origins": ["https://portal.accesshub.example"],
    "keycloak_public_url": "https://auth.accesshub.example",
    "keycloak_internal_url": "https://keycloak.internal.example",
    "portal_url": "https://portal.accesshub.example",
    "smtp_host": "smtp.accesshub.example",
    "smtp_starttls": True,
}


def test_production_requires_https_invitation_links() -> None:
    with pytest.raises(ValidationError, match="https"):
        make_settings(**{**PRODUCTION, "portal_url": "http://portal.accesshub.example"})


def test_production_requires_encrypted_smtp() -> None:
    with pytest.raises(ValidationError, match="STARTTLS"):
        make_settings(**{**PRODUCTION, "smtp_starttls": False})


@pytest.mark.parametrize("environment", ["development", "test"])
@pytest.mark.parametrize("host", ["smtp.gmail.com", "smtp.accesshub.example", "10.0.0.5"])
def test_outside_production_mail_can_only_go_to_local_mailpit(environment, host) -> None:
    with pytest.raises(ValidationError, match="Mailpit"):
        make_settings(environment=environment, smtp_host=host)


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "mailpit"])
def test_local_mailpit_hosts_are_allowed(host) -> None:
    assert make_settings(smtp_host=host).smtp_host == host


def test_smtp_credentials_must_come_in_pairs() -> None:
    with pytest.raises(ValidationError, match="together"):
        make_settings(smtp_username="api")


@pytest.mark.parametrize("sender", ["no-address", "a@b.test\r\nBcc: x@evil.test"])
def test_sender_must_be_one_line_with_an_address(sender) -> None:
    with pytest.raises(ValidationError, match="mail_from"):
        make_settings(mail_from=sender)


def test_smtp_password_is_hidden_when_printed() -> None:
    settings = make_settings(smtp_username="api", smtp_password="hunter2-smtp")  # noqa: S106 - fake

    assert "hunter2-smtp" not in repr(settings) and "hunter2-smtp" not in str(settings.model_dump())


def test_production_requires_https_for_internal_keycloak_traffic() -> None:
    # The internal connection carries the client secret and admin calls (added in Phase 2).
    # Everything else is a valid production setup, so ONLY the internal URL can cause the error.
    with pytest.raises(ValidationError, match="https"):
        make_settings(**{**PRODUCTION, "keycloak_internal_url": "http://keycloak:8080"})


def test_keycloak_issuer_is_built_from_public_url() -> None:
    settings = make_settings(keycloak_public_url="http://localhost:8080/", keycloak_realm="accesshub")

    assert settings.keycloak_issuer == "http://localhost:8080/realms/accesshub"


def test_api_refuses_to_start_without_keycloak_client_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ACCESSHUB_KEYCLOAK_CLIENT_SECRET", raising=False)

    with pytest.raises(ValidationError, match="keycloak_client_secret"):
        Settings(_env_file=None, db_app_password=SecretStr("x"))  # type: ignore[call-arg]


def test_token_lifetime_policy_defaults_to_five_minutes_with_30_seconds_skew() -> None:
    settings = make_settings()
    assert settings.access_token_max_lifetime_seconds == 300
    assert settings.token_clock_skew_seconds == 30


@pytest.mark.parametrize(
    "overrides",
    [
        {"access_token_max_lifetime_seconds": 30},  # below the 60 s floor
        {"access_token_max_lifetime_seconds": 7200},  # above the 1 h ceiling
        {"token_clock_skew_seconds": -1},
        {"token_clock_skew_seconds": 300},  # above the 120 s ceiling
        {"access_token_max_lifetime_seconds": 60, "token_clock_skew_seconds": 60},  # skew >= lifetime
    ],
)
def test_unsafe_token_lifetime_settings_are_rejected(overrides) -> None:
    with pytest.raises(ValidationError):
        make_settings(**overrides)
