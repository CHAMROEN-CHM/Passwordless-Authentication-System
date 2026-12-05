"""Liveness and readiness endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_returns_ok(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_ready_reports_503_when_database_is_down(client: TestClient) -> None:
    response = client.get("/ready")

    assert response.status_code == 503
    assert response.json() == {"status": "unavailable", "checks": {"database": "unavailable"}}


def test_ready_failure_does_not_leak_internal_details(client: TestClient) -> None:
    body = client.get("/ready").text.lower()

    for internal_detail in ("127.0.0.1", "accesshub_app", "psycopg", "traceback", "connection refused"):
        assert internal_detail not in body
