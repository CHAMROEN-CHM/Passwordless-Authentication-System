"""`require_permission(...)`: the server-side check on every protected route.

Hiding a button in the portal is NOT security; this dependency is. A route-walking test fails if any
/api/v1 route does not use it (deny by default).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.authz.permissions import Permission
from app.authz.principal import (
    OnboardingPrincipal,
    Principal,
    TenantPrincipal,
    deny,
    get_onboarding_principal,
    get_principal,
)
from app.db.dependencies import get_db_session

PermissionCheck = Callable[..., Awaitable[Principal]]


def require_permission(permission: Permission) -> PermissionCheck:
    async def check(
        request: Request,
        principal: Principal = Depends(get_principal),  # noqa: B008
        session: AsyncSession = Depends(get_db_session),  # noqa: B008
    ) -> Principal:
        if permission not in principal.permissions:
            route = request.scope.get("route")
            await deny(
                request,
                session,
                action="authz.denied",
                reason=f"missing_permission:{permission}",
                actor=principal.actor,
                company_id=principal.company_id if isinstance(principal, TenantPrincipal) else None,
                details={"method": request.method, "route": getattr(route, "path", None)},
            )
        return principal

    check.required_permission = permission  # type: ignore[attr-defined]  # read by the deny-by-default test
    return check


def require_self_activation() -> Callable[..., Awaitable[OnboardingPrincipal]]:
    """The ONE route an invited employee may call: POST /activation (step 3.5).

    Declares `self:activate`, which no role holds - only the onboarding principal carries it, and nothing
    else. Every other route keeps using require_permission(...) -> get_principal, which denies invited
    employees, so being let through here grants nothing anywhere else."""

    async def check(
        request: Request,
        principal: OnboardingPrincipal = Depends(get_onboarding_principal),  # noqa: B008
        session: AsyncSession = Depends(get_db_session),  # noqa: B008
    ) -> OnboardingPrincipal:
        if Permission.SELF_ACTIVATE not in principal.permissions:  # defence in depth
            await deny(
                request,
                session,
                action="authz.denied",
                reason=f"missing_permission:{Permission.SELF_ACTIVATE}",
                actor=principal.actor,
                company_id=principal.company_id,
            )
        return principal

    check.required_permission = Permission.SELF_ACTIVATE  # type: ignore[attr-defined]  # read by the guard test
    return check
