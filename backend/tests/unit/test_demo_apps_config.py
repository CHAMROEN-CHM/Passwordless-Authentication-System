"""Demo-app configuration (demo_apps/oidc/config.py): defaults, the approved values, and refusal of unsafe values."""

from __future__ import annotations

import pytest
from pydantic import SecretStr, ValidationError

from demo_apps.oidc.config import FinanceSettings, HrSettings

SECRET = "s" * 40


def hr(**overrides) -> HrSettings:
    values = {"client_secret": SecretStr(SECRET), "environment": "development", **overrides}
    return HrSettings(_env_file=None, **values)  # type: ignore[call-arg]


def test_hr_defaults_are_the_approved_phase_4_1_values() -> None:
    s = hr()
    assert s.client_id == "hr-app" and s.display_name == "AccessHub demo: HR"
    assert s.redirect_uri == "http://localhost:8001/callback"  # Q1
    assert s.post_logout_redirect_uri == "http://localhost:8001/"  # Q2
    assert s.issuer == "http://localhost:8080/realms/accesshub"
    assert s.cookie_name == "hr_session" and s.required_role == "user"
    assert s.idle_timeout_seconds == 1800 and s.absolute_timeout_seconds == 36000
    assert not s.secure_cookies and s.keycloak_origin == "http://localhost:8080"


def test_finance_defaults_are_the_approved_phase_4_1_values() -> None:
    s = FinanceSettings(_env_file=None, client_secret=SecretStr(SECRET))  # type: ignore[call-arg]
    assert s.client_id == "finance-app" and s.display_name == "AccessHub demo: Finance"
    assert s.redirect_uri == "http://localhost:8002/callback"
    assert s.post_logout_redirect_uri == "http://localhost:8002/"
    assert s.cookie_name == "finance_session"


def test_each_application_reads_its_own_approved_secret_variable(monkeypatch) -> None:
    monkeypatch.setenv("HR_APP_CLIENT_SECRET", "h" * 40)
    monkeypatch.setenv("FINANCE_APP_CLIENT_SECRET", "f" * 40)
    assert HrSettings(_env_file=None).client_secret.get_secret_value() == "h" * 40  # type: ignore[call-arg]
    assert FinanceSettings(_env_file=None).client_secret.get_secret_value() == "f" * 40  # type: ignore[call-arg]


def test_a_missing_secret_stops_the_application(monkeypatch) -> None:
    monkeypatch.delenv("HR_APP_CLIENT_SECRET", raising=False)
    with pytest.raises(ValidationError):
        HrSettings(_env_file=None)  # type: ignore[call-arg]


def test_the_secret_never_appears_in_repr_or_errors() -> None:
    assert SECRET not in repr(hr()) and SECRET not in str(hr().model_dump())
    leaky = "leak-" + "x" * 10
    with pytest.raises(ValidationError) as refused:
        hr(client_secret=SecretStr(leaky))
    assert leaky not in str(refused.value)


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"client_secret": SecretStr("short")}, "at least 32"),
        ({"client_secret": SecretStr("x" * 31 + " ")}, "printable ASCII"),
        ({"client_secret": SecretStr("x" * 40 + "é")}, "printable ASCII"),
        ({"client_id": "HR App"}, "client id"),
        ({"cookie_name": "hr session"}, "cookie name"),
        ({"required_role": "User Role"}, "required role"),
        ({"issuer": "http://localhost:8080/realms/accesshub/"}, "issuer must be"),
        ({"issuer": "http://localhost:8080/auth/realms/accesshub"}, "issuer must be"),
        ({"issuer": "http://localhost:8080/realms/accesshub?x=1"}, "issuer must not contain"),
        ({"issuer": "http://keycloak.example/realms/accesshub"}, "outside production"),
        ({"issuer": "ftp://localhost/realms/accesshub"}, "http(s) URL"),
        ({"base_url": "http://localhost:8001/"}, "origin only"),
        ({"base_url": "http://localhost:8001/app"}, "origin only"),
        ({"base_url": "http://localhost"}, "name its port"),
        ({"base_url": "http://0.0.0.0:8001"}, "outside production"),
        ({"base_url": "http://user:pw@localhost:8001"}, "credentials"),
        ({"idle_timeout_seconds": 0}, "idle timeout"),
        ({"idle_timeout_seconds": 40000}, "idle timeout"),
        ({"http_timeout_seconds": 0}, "HTTP timeout"),
        ({"clock_skew_seconds": 600}, "clock-skew"),
        ({"max_token_lifetime_seconds": 0}, "token lifetime"),
        ({"allowed_hosts": ("localhost:8001",)}, "allowed_hosts"),
        ({"display_name": "  "}, "names must not be empty"),
    ],
)
def test_unsafe_values_are_refused(overrides, fragment) -> None:
    with pytest.raises(ValidationError) as refused:
        hr(**overrides)
    assert fragment in str(refused.value)


def test_production_requires_https_everywhere_and_a_host_prefixed_cookie() -> None:
    with pytest.raises(ValidationError) as refused:
        hr(environment="production")
    message = str(refused.value)
    assert "https in production" in message and "__Host-" in message
    s = hr(environment="production", issuer="https://id.example.com/realms/accesshub",
           base_url="https://hr.example.com", cookie_name="__Host-hr_session")
    assert s.secure_cookies and s.redirect_uri == "https://hr.example.com/callback"


def test_settings_are_immutable() -> None:
    s = hr()
    with pytest.raises(ValidationError):
        s.client_id = "finance-app"  # type: ignore[misc]
