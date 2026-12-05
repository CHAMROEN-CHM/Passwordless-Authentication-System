"""Who is calling, and for which company? (docs/phase-2-design.md, section 2)

The company is ALWAYS derived from the verified token's `sub` via our database, and must agree with
the token's organization claim. Nothing the client sends can choose the tenant.

Two resolvers share the same checks:
* get_principal - every route: only ACTIVE employees (and platform administrators).
* get_onboarding_principal - ONLY POST /activation (step 3.5): an INVITED employee is let through, holding
  nothing but `self:activate`. It is deliberately not part of `Principal`, so no other route accepts it.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any, NoReturn

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.service import Actor, ActorType, AuditEntry, Outcome, RequestMeta, record_separately
from app.auth.dependencies import get_verified_token
from app.auth.tokens import VerifiedToken
from app.authz.permissions import PLATFORM_ADMIN_PERMISSIONS, Permission, permissions_for_roles
from app.db.dependencies import get_db_session
from app.db.models import Company, Employee, EmployeeRole, PlatformAdmin
from app.db.tenant import set_tenant_context, set_user_context

ACCESS_DENIED = "Access denied"  # one message for every denial reason


@dataclass(frozen=True)
class TenantPrincipal:
    subject: uuid.UUID
    employee_id: uuid.UUID
    company_id: uuid.UUID
    roles: frozenset[str]

    @property
    def permissions(self) -> frozenset[Permission]:
        return permissions_for_roles(self.roles)

    @property
    def actor(self) -> Actor:
        return Actor(ActorType.EMPLOYEE, id=self.employee_id, sub=self.subject)


@dataclass(frozen=True)
class PlatformPrincipal:
    subject: uuid.UUID
    platform_admin_id: uuid.UUID

    @property
    def permissions(self) -> frozenset[Permission]:
        return PLATFORM_ADMIN_PERMISSIONS

    @property
    def actor(self) -> Actor:
        return Actor(ActorType.PLATFORM_ADMIN, id=self.platform_admin_id, sub=self.subject)


Principal = TenantPrincipal | PlatformPrincipal


@dataclass(frozen=True)
class OnboardingPrincipal:
    """An employee finishing onboarding - who may do NOTHING else. Built only by get_onboarding_principal."""

    subject: uuid.UUID
    employee_id: uuid.UUID
    company_id: uuid.UUID
    status: str  # "invited", or "active" (activation already done: a repeated call changes nothing)
    auth_time: datetime | None  # Keycloak's auth_time: when the person last REALLY authenticated

    @property
    def permissions(self) -> frozenset[Permission]:
        return frozenset({Permission.SELF_ACTIVATE})

    @property
    def actor(self) -> Actor:
        return Actor(ActorType.EMPLOYEE, id=self.employee_id, sub=self.subject)


async def deny(
    request: Request,
    session: AsyncSession,
    *,
    action: str,
    reason: str,
    actor: Actor,
    company_id: uuid.UUID | None,
    details: dict[str, Any] | None = None,
) -> NoReturn:
    """Undo the request's work, record the denial in its own transaction, answer 403."""
    await session.rollback()
    await record_separately(
        request.app.state.session_factory,
        AuditEntry(
            action, Outcome.DENIED, actor, company_id=company_id, reason=reason, details=details or {}
        ),
        RequestMeta.from_request(request),
    )
    raise HTTPException(status.HTTP_403_FORBIDDEN, detail=ACCESS_DENIED)


async def get_principal(
    request: Request,
    token: VerifiedToken = Depends(get_verified_token),  # noqa: B008
    session: AsyncSession = Depends(get_db_session),  # noqa: B008
) -> Principal:
    # 1. Authenticated user, company not yet known: RLS lets us see only our OWN rows.
    await set_user_context(session, token.subject)

    admin_id = await _platform_admin_id(session, token)
    if admin_id is not None:
        actor = Actor(ActorType.PLATFORM_ADMIN, id=admin_id, sub=token.subject)
        if token.organization is not None:  # R6: platform admins are never organization members
            await deny(
                request,
                session,
                action="auth.tenant_mismatch",
                reason="platform_admin_with_organization",
                actor=actor,
                company_id=None,
                details=_token_org(token),
            )
        principal: Principal = PlatformPrincipal(subject=token.subject, platform_admin_id=admin_id)
        request.state.principal = principal
        return principal

    employee, company = await _company_member(request, session, token, allowed_statuses=ACTIVE_ONLY)

    # 5. Roles are read from the database on EVERY request: revocation takes effect immediately.
    roles = await session.scalars(
        select(EmployeeRole.role).where(
            EmployeeRole.company_id == company.id, EmployeeRole.employee_id == employee.id
        )
    )
    principal = TenantPrincipal(
        subject=token.subject, employee_id=employee.id, company_id=company.id, roles=frozenset(roles)
    )
    request.state.principal = principal
    return principal


async def get_onboarding_principal(
    request: Request,
    token: VerifiedToken = Depends(get_verified_token),  # noqa: B008
    session: AsyncSession = Depends(get_db_session),  # noqa: B008
) -> OnboardingPrincipal:
    """ONLY for POST /activation. Exactly the checks of get_principal, except that an INVITED employee
    passes - with no role and no permission other than self:activate. Roles are not even read."""
    await set_user_context(session, token.subject)

    admin_id = await _platform_admin_id(session, token)
    if admin_id is not None:  # platform-admin onboarding is a later step with its own subject
        await deny(
            request,
            session,
            action="authz.denied",
            reason="activation_not_applicable:platform_admin",
            actor=Actor(ActorType.PLATFORM_ADMIN, id=admin_id, sub=token.subject),
            company_id=None,
        )

    employee, company = await _company_member(request, session, token, allowed_statuses=ONBOARDING)
    principal = OnboardingPrincipal(
        subject=token.subject,
        employee_id=employee.id,
        company_id=company.id,
        status=employee.status,
        auth_time=token.auth_time,
    )
    request.state.principal = principal
    return principal


ACTIVE_ONLY = frozenset({"active"})
ONBOARDING = frozenset({"invited", "active"})


async def _platform_admin_id(session: AsyncSession, token: VerifiedToken) -> uuid.UUID | None:
    return await session.scalar(
        select(PlatformAdmin.id).where(PlatformAdmin.keycloak_user_id == token.subject)
    )


async def _company_member(
    request: Request,
    session: AsyncSession,
    token: VerifiedToken,
    *,
    allowed_statuses: frozenset[str],
) -> tuple[Employee, Company]:
    """Steps 2-4, shared by both resolvers. Sets the tenant context; denies (403 + audit) on any failure."""
    employee = await session.scalar(select(Employee).where(Employee.keycloak_user_id == token.subject))
    if employee is None:
        await deny(
            request,
            session,
            action="auth.principal_not_found",
            reason="no_employee_for_subject",
            actor=Actor(ActorType.UNKNOWN, sub=token.subject),
            company_id=None,
        )

    # 2. Company comes from OUR database, never from the request.
    actor = Actor(ActorType.EMPLOYEE, id=employee.id, sub=token.subject)
    await set_tenant_context(session, employee.company_id)
    company = await session.get(Company, employee.company_id)

    # 3. Only allowed statuses (get_principal: active only - invited / suspended / offboarded are denied).
    if employee.status not in allowed_statuses:
        await deny(
            request,
            session,
            action="auth.inactive_account",
            reason=f"employee_{employee.status}",
            actor=actor,
            company_id=employee.company_id,
        )
    if company is None or company.status != "active":
        await deny(
            request,
            session,
            action="auth.inactive_account",
            reason="company_not_active",
            actor=actor,
            company_id=employee.company_id,
        )

    # 4. Keycloak's organization claim must name exactly this company (id AND alias).
    org = token.organization
    if org is None or org.id != company.keycloak_org_id or org.alias != company.slug:
        await deny(
            request,
            session,
            action="auth.tenant_mismatch",
            reason="organization_claim_missing" if org is None else "organization_claim_mismatch",
            actor=actor,
            company_id=employee.company_id,
            details=_token_org(token),
        )
    return employee, company


def _token_org(token: VerifiedToken) -> dict[str, Any]:
    if token.organization is None:
        return {}
    return {
        "claimed_organization": token.organization.alias,
        "claimed_organization_id": token.organization.id,
    }
