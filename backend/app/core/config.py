"""Application configuration.

Settings come from environment variables with the prefix ``ACCESSHUB_`` or from the project's
``.env`` file (real environment variables win over ``.env``).

Security rules enforced here:
* Required secrets have NO default, so the app refuses to start without them ("fail fast").
* Secrets are ``SecretStr``: they show as ``**********`` in logs, errors and ``repr()``.
* The running API (``Settings``) only knows the low-privilege ``accesshub_app`` password.
  Only Alembic (``MigrationSettings``) loads the schema-owner password.
"""

from __future__ import annotations

import ipaddress
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

# backend/app/core/config.py -> parents[3] is the project root that holds .env
PROJECT_ROOT_ENV_FILE = Path(__file__).resolve().parents[3] / ".env"

# Outside production, mail may ONLY go to the local Mailpit catcher, which delivers nothing (decision D3).
LOCAL_MAIL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "mailpit"})


class _DatabaseLocation(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ACCESSHUB_",
        env_file=PROJECT_ROOT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",  # .env also holds Postgres/Keycloak variables that are not ours
    )

    db_host: str = "localhost"
    db_port: int = 5433
    db_name: str = "accesshub"

    def _url(self, username: str, password: SecretStr) -> URL:
        # URL.create escapes special characters and hides the password when printed.
        return URL.create(
            drivername="postgresql+psycopg",
            username=username,
            password=password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
            # Every connection built from these settings gets a connect timeout. Without one, an
            # unreachable address (e.g. IPv6 ::1 when Docker only publishes IPv4) can hang forever.
            query={"connect_timeout": "5"},
        )


class Settings(_DatabaseLocation):
    """Configuration of the running API."""

    environment: Literal["development", "test", "production"] = "development"

    db_app_user: str = "accesshub_app"
    db_app_password: SecretStr  # required - no default on purpose

    cors_origins: list[str] = ["http://localhost:5173"]

    # Public URL: what browsers use and what appears as "iss" in every token.
    keycloak_public_url: str = "http://localhost:8080"
    # Internal URL: how this API reaches Keycloak (http://keycloak:8080 inside Docker).
    keycloak_internal_url: str = "http://localhost:8080"
    keycloak_realm: str = "accesshub"

    # The API's own Keycloak service account (realm-management: manage-users, manage-organizations).
    keycloak_client_id: str = "accesshub-backend"
    keycloak_client_secret: SecretStr  # required - no default on purpose

    # Access tokens must name this API in "aud" and come from one of these clients ("azp").
    api_audience: str = "accesshub-api"
    allowed_token_clients: list[str] = ["accesshub-portal"]
    jwks_cache_ttl_seconds: float = 300.0
    jwks_refresh_cooldown_seconds: float = 30.0

    # Two DIFFERENT things (never mix them up):
    # * clock skew: tolerance for servers whose clocks differ slightly (used for exp / iat / nbf);
    # * maximum lifetime: the policy for how long ANY access token may be valid (exp - iat).
    #   Skew never extends the lifetime: a 329-second token is rejected even with 30 s skew.
    token_clock_skew_seconds: int = Field(default=30, ge=0, le=120)
    access_token_max_lifetime_seconds: int = Field(default=300, ge=60, le=3600)

    # Invitation links point at the portal's /invite page (the token goes in the URL fragment).
    portal_url: str = "http://localhost:5173"
    # Outgoing mail. Development: Mailpit on 127.0.0.1:1025 (host) or mailpit:1025 (inside Docker).
    smtp_host: str = "127.0.0.1"  # IPv4 explicitly: on Windows "localhost" tries ::1 first (slow)
    smtp_port: int = Field(default=1025, ge=1, le=65535)
    smtp_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    smtp_starttls: bool = False
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    mail_from: str = "AccessHub <no-reply@accesshub.localhost>"

    # The public redeem endpoint (decision D7): at most N attempts per client address per window.
    redeem_rate_limit_attempts: int = Field(default=10, ge=1, le=1000)
    redeem_rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    # Reverse proxies whose X-Forwarded-For may be believed (CIDR list). Empty = believe nobody:
    # the direct peer address is used and the header is ignored.
    trusted_proxies: list[str] = []
    # The Keycloak client the passkey set-up link returns to (must allow <portal_url>/auth/callback).
    portal_client_id: str = "accesshub-portal"
    # Phase 5 (decision D5): the INTERNAL id (a UUID, not the name "hr-app") of the HR application's Keycloak
    # client, whose role `user` AccessHub grants as `hr_app_user`. The service account may not look clients
    # up, so it is configured. Not set (the default, e.g. for the permanent realm, D4): granting HR access
    # answers 409 "The HR application is not set up in this environment". Not a secret.
    hr_app_client_uuid: uuid.UUID | None = None

    @field_validator("cors_origins")
    @classmethod
    def _exact_origins_only(cls, origins: list[str]) -> list[str]:
        for origin in origins:
            if "*" in origin:
                raise ValueError("Wildcard CORS origins are not allowed; list exact origins.")
            if not origin.startswith(("http://", "https://")):
                raise ValueError(f"CORS origin must start with http:// or https://: {origin!r}")
        return origins

    @field_validator("keycloak_public_url", "keycloak_internal_url", "portal_url")
    @classmethod
    def _http_url(cls, url: str) -> str:
        if not url.startswith(("http://", "https://")):
            raise ValueError("Keycloak and portal URLs must start with http:// or https://")
        return url.rstrip("/")

    @field_validator("trusted_proxies")
    @classmethod
    def _proxy_networks(cls, proxies: list[str]) -> list[str]:
        for proxy in proxies:
            network = ipaddress.ip_network(proxy, strict=True)  # raises ValueError if malformed
            if network.prefixlen == 0:
                raise ValueError(
                    "trusting every address (/0) as a proxy would let anyone forge client addresses"
                )
        return proxies

    @property
    def trusted_proxy_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(p, strict=True) for p in self.trusted_proxies]

    @field_validator("mail_from")
    @classmethod
    def _single_line_sender(cls, sender: str) -> str:
        if "@" not in sender or any(c in sender for c in "\r\n"):
            raise ValueError("mail_from must be one line containing an e-mail address")
        return sender

    @model_validator(mode="after")
    def _mail_stays_local_outside_production(self) -> Settings:
        if self.environment != "production" and self.smtp_host.lower() not in LOCAL_MAIL_HOSTS:
            raise ValueError(
                f"smtp_host must be the local Mailpit catcher outside production ({sorted(LOCAL_MAIL_HOSTS)})"
            )
        return self

    @model_validator(mode="after")
    def _smtp_credentials_come_in_pairs(self) -> Settings:
        if (self.smtp_username is None) != (self.smtp_password is None):
            raise ValueError("smtp_username and smtp_password must be set together")
        return self

    @field_validator("allowed_token_clients")
    @classmethod
    def _at_least_one_client(cls, clients: list[str]) -> list[str]:
        if not clients or any(not c.strip() for c in clients):
            raise ValueError("allowed_token_clients must list at least one non-empty client id")
        return clients

    @model_validator(mode="after")
    def _skew_smaller_than_lifetime(self) -> Settings:
        if self.token_clock_skew_seconds >= self.access_token_max_lifetime_seconds:
            raise ValueError(
                "token_clock_skew_seconds must be smaller than access_token_max_lifetime_seconds"
            )
        return self

    @model_validator(mode="after")
    def _production_requires_https(self) -> Settings:
        if self.environment == "production":
            insecure = [o for o in self.cors_origins if not o.startswith("https://")]
            urls = (self.keycloak_public_url, self.keycloak_internal_url, self.portal_url)
            if insecure or not all(u.startswith("https://") for u in urls):
                raise ValueError("In production, CORS origins, Keycloak and portal URLs must use https://")
            if not self.smtp_starttls:
                raise ValueError("In production, SMTP must use STARTTLS (smtp_starttls=true)")
        return self

    @property
    def docs_enabled(self) -> bool:
        """Interactive API docs help in development but give attackers a map in production."""
        return self.environment != "production"

    @property
    def keycloak_issuer(self) -> str:
        return f"{self.keycloak_public_url}/realms/{self.keycloak_realm}"

    @property
    def jwks_path(self) -> str:
        """Path of Keycloak's public signing keys, relative to the internal URL."""
        return f"/realms/{self.keycloak_realm}/protocol/openid-connect/certs"

    def database_url(self) -> URL:
        return self._url(self.db_app_user, self.db_app_password)


class MigrationSettings(_DatabaseLocation):
    """Configuration for Alembic migrations only (schema owner role). Never used by the API."""

    db_owner_user: str = "accesshub_owner"
    db_owner_password: SecretStr  # required - no default on purpose
    # Name of the runtime role that migrations GRANT table privileges to (not a secret).
    db_app_user: str = "accesshub_app"

    def database_url(self) -> URL:
        return self._url(self.db_owner_user, self.db_owner_password)


@lru_cache
def get_settings() -> Settings:
    return Settings()
