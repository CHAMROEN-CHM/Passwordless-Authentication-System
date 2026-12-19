"""HTTP-level protections: security headers, CORS allowlist, hidden docs in production."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import make_settings

PORTAL_ORIGIN = "http://localhost:5173"


def test_security_headers_on_every_response(client: TestClient) -> None:
    for path in ("/health", "/ready", "/does-not-exist"):
        headers = client.get(path).headers

        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["cache-control"] == "no-store"
        assert headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"


def test_cors_allows_the_portal_origin(client: TestClient) -> None:
    response = client.options(
        "/health",
        headers={"Origin": PORTAL_ORIGIN, "Access-Control-Request-Method": "GET"},
    )

    assert response.headers.get("access-control-allow-origin") == PORTAL_ORIGIN
    # Tokens travel in the Authorization header, never in cookies.
    assert "access-control-allow-credentials" not in response.headers


def test_cors_rejects_unknown_origins(client: TestClient) -> None:
    response = client.options(
        "/health",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
    )

    assert "access-control-allow-origin" not in response.headers


def test_api_docs_available_in_development() -> None:
    with TestClient(create_app(make_settings(environment="development"))) as client:
        assert client.get("/openapi.json").status_code == 200
        assert client.get("/docs").status_code == 200


def test_api_docs_hidden_in_production() -> None:
    settings = make_settings(
        environment="production",
        cors_origins=["https://portal.accesshub.example"],
        keycloak_public_url="https://auth.accesshub.example",
        keycloak_internal_url="https://keycloak.internal.example",
        portal_url="https://portal.accesshub.example",  # Phase 3: production also needs these two
        smtp_host="smtp.accesshub.example",
        smtp_starttls=True,
    )
    with TestClient(create_app(settings)) as client:
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/docs").status_code == 404
