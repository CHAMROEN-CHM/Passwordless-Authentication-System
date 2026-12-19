"""Per-application settings of a demo relying party (docs/phase-4-plan.md section 24.2, `config.py`).

Each application reads its own prefix from the environment (or the project's git-ignored `.env`): `HR_APP_...`
for HR and `FINANCE_APP_...` for Finance. The only secret is the client secret (`HR_APP_CLIENT_SECRET` /
`FINANCE_APP_CLIENT_SECRET`, approved name Q5): a `SecretStr`, never logged, never part of an error message.
The settings refuse to load when anything is unsafe, so a misconfigured application never starts.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT_ENV_FILE = Path(__file__).resolve().parents[3] / ".env"

MIN_CLIENT_SECRET_LENGTH = 32  # the setup script refuses shorter secrets too (section 17)
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1"})
CLIENT_ID = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
REALM_PATH = re.compile(r"^/realms/[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
COOKIE_NAME = re.compile(r"^(__Host-)?[a-z][a-z0-9_]{0,40}$")
ROLE_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
CALLBACK_PATH = "/callback"  # approved Q1
POST_LOGOUT_PATH = "/"  # approved Q2
BACKCHANNEL_PATH = "/backchannel-logout"  # approved Q3


class RelyingPartySettings(BaseSettings):
    """Validated configuration of ONE demo application. Subclasses only choose the prefix and the defaults."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",  # the shared .env also holds every other component's variables
        frozen=True,
    )

    environment: Literal["development", "test", "production"] = "development"
    issuer: str = "http://localhost:8080/realms/accesshub"
    client_id: str
    client_secret: SecretStr
    base_url: str  # how browsers reach this application, e.g. http://localhost:8001 (exact redirect URIs)
    display_name: str
    application_name: str  # short name in pages and audit events, e.g. "HR"
    cookie_name: str
    required_role: str = "user"  # P4-D2: the application's client role
    allowed_hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "host.docker.internal")
    idle_timeout_seconds: int = 30 * 60
    absolute_timeout_seconds: int = 10 * 60 * 60  # Keycloak's SSO session maximum
    http_timeout_seconds: float = 5.0
    clock_skew_seconds: int = 30
    max_token_lifetime_seconds: int = 300

    @model_validator(mode="after")
    def _refuse_unsafe_values(self) -> RelyingPartySettings:
        problems: list[str] = []
        secret = self.client_secret.get_secret_value()
        if len(secret) < MIN_CLIENT_SECRET_LENGTH:
            problems.append(f"the client secret must be at least {MIN_CLIENT_SECRET_LENGTH} characters")
        if secret != secret.strip() or any(ord(c) < 33 or ord(c) > 126 for c in secret):
            problems.append("the client secret must be printable ASCII without spaces")
        if not CLIENT_ID.fullmatch(self.client_id):
            problems.append("the client id is not a plain lower-case identifier")
        if not COOKIE_NAME.fullmatch(self.cookie_name):
            problems.append("the cookie name is not a plain lower-case identifier")
        if not ROLE_NAME.fullmatch(self.required_role):
            problems.append("the required role is not a plain lower-case identifier")
        if not self.display_name.strip() or not self.application_name.strip():
            problems.append("the display and application names must not be empty")
        problems += _url_problems("issuer", self.issuer, self.environment, realm_path=True)
        problems += _url_problems("base_url", self.base_url, self.environment, realm_path=False)
        if self.environment == "production" and not self.cookie_name.startswith("__Host-"):
            problems.append("in production the cookie name must use the __Host- prefix")
        if not self.allowed_hosts or any(not h or "/" in h or ":" in h for h in self.allowed_hosts):
            problems.append("allowed_hosts must be plain host names")
        if not 0 < self.idle_timeout_seconds <= self.absolute_timeout_seconds:
            problems.append("the idle timeout must be positive and not longer than the absolute timeout")
        if not 0 < self.http_timeout_seconds <= 30:
            problems.append("the HTTP timeout must be between 0 and 30 seconds")
        if not 0 <= self.clock_skew_seconds <= 120:
            problems.append("the clock-skew tolerance must be between 0 and 120 seconds")
        if not 0 < self.max_token_lifetime_seconds <= 3600:
            problems.append("the maximum token lifetime must be between 1 and 3600 seconds")
        if problems:
            # Never echo values: the secret must not appear in any message.
            raise ValueError("Unsafe relying-party configuration: " + "; ".join(problems))
        return self

    # ------------------------------------------------------------------ derived values (never from a request)

    @property
    def origin(self) -> str:
        return self.base_url

    @property
    def redirect_uri(self) -> str:
        return self.base_url + CALLBACK_PATH

    @property
    def post_logout_redirect_uri(self) -> str:
        return self.base_url + POST_LOGOUT_PATH

    @property
    def secure_cookies(self) -> bool:
        return self.base_url.startswith("https://")

    @property
    def keycloak_origin(self) -> str:
        parts = urlsplit(self.issuer)
        return f"{parts.scheme}://{parts.netloc}"


def _url_problems(name: str, value: str, environment: str, *, realm_path: bool) -> list[str]:
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return [f"{name} is not a valid URL"]
    problems: list[str] = []
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return [f"{name} must be an http(s) URL with a host"]
    if parts.query or parts.fragment or parts.username or parts.password:
        problems.append(f"{name} must not contain a query, fragment or credentials")
    if realm_path:
        if not REALM_PATH.fullmatch(parts.path):
            problems.append(f"{name} must be <origin>/realms/<realm> with no trailing slash")
    elif parts.path not in {""}:
        problems.append(f"{name} must be an origin only (no path, no trailing slash)")
    if environment == "production":
        if parts.scheme != "https":
            problems.append(f"{name} must use https in production")
    elif parts.scheme != "http" or parts.hostname not in LOCAL_HOSTS:
        problems.append(f"{name} must be http://localhost or http://127.0.0.1 outside production")
    if not realm_path and environment != "production" and port is None:
        problems.append(f"{name} must name its port (redirect URIs are exact)")
    return problems


class HrSettings(RelyingPartySettings):
    """HR demo application: Keycloak client `hr-app` (Phase 4.1, approved Q1-Q10)."""

    model_config = SettingsConfigDict(env_prefix="HR_APP_")

    client_id: str = "hr-app"
    base_url: str = "http://localhost:8001"
    display_name: str = "AccessHub demo: HR"
    application_name: str = "HR"
    cookie_name: str = "hr_session"


class FinanceSettings(RelyingPartySettings):
    """Finance demo application: Keycloak client `finance-app` (Phase 4.1, approved Q1-Q10)."""

    model_config = SettingsConfigDict(env_prefix="FINANCE_APP_")

    client_id: str = "finance-app"
    base_url: str = "http://localhost:8002"
    display_name: str = "AccessHub demo: Finance"
    application_name: str = "Finance"
    cookie_name: str = "finance_session"
