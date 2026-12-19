"""Deny by default: every /api/v1 route must declare exactly one permission check.

A route added later without require_permission(...) makes this test fail. The only exceptions are listed
explicitly in PUBLIC_API_ROUTES and must declare NO permission (each has its own dedicated tests).
"""

from __future__ import annotations

from fastapi.routing import APIRoute

from app.authz.permissions import Permission
from app.main import create_app
from tests.conftest import make_settings

# Public by design (docs/phase-3-design.md section 9): rate-limited, one generic answer.
PUBLIC_API_ROUTES = {("POST", "/api/v1/invitations/redeem")}


def _declared_permissions(dependant) -> list[Permission]:
    found = []
    for dependency in dependant.dependencies:
        permission = getattr(dependency.call, "required_permission", None)
        if permission is not None:
            found.append(permission)
        found.extend(_declared_permissions(dependency))
    return found


def _walk(routes) -> list[APIRoute]:
    """Collect APIRoutes, descending into included routers (FastAPI >= 0.16x wraps them instead of
    copying their routes into the app). If FastAPI changes this again, the `>= 20` check below fails
    loudly rather than this guard silently checking nothing."""
    found: list[APIRoute] = []
    for route in routes:
        if isinstance(route, APIRoute):
            found.append(route)
        elif hasattr(route, "original_router"):
            found.extend(_walk(route.original_router.routes))
    return found


def _api_routes() -> list[APIRoute]:
    return _walk(create_app(make_settings()).routes)


def test_every_api_route_declares_exactly_one_permission() -> None:
    api_routes = [r for r in _api_routes() if r.path.startswith("/api/v1")]
    assert len(api_routes) >= 20

    for route in api_routes:
        permissions = _declared_permissions(route.dependant)
        public = {(method, route.path) for method in route.methods} <= PUBLIC_API_ROUTES
        expected = 0 if public else 1
        assert len(permissions) == expected, f"{sorted(route.methods)} {route.path} declares {permissions}"


def test_the_public_api_allowlist_is_exact() -> None:
    public = {
        (method, route.path)
        for route in _api_routes()
        if route.path.startswith("/api/v1") and not _declared_permissions(route.dependant)
        for method in route.methods
    }
    assert public == PUBLIC_API_ROUTES


def test_only_health_endpoints_are_public() -> None:
    public = {r.path for r in _api_routes() if not r.path.startswith("/api/v1")}
    assert public == {"/health", "/ready"}
