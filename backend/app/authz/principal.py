"""Who is calling, and for which company? (docs/phase-2-design.md, section 2)

The company is ALWAYS derived from the verified token's `sub` via our database, and must agree with
the token's organization claim. Nothing the client sends can choose the tenant.

Two resolvers share the same checks:
* get_principal - every route: only ACTIVE employees (and platform administrators). Their roles are read from
  the database on every request: standing roles, plus (Phase 6, ADR-0009) temporary grants from APPROVED
  privileged access requests whose `expires_at` is still in the future by the DATABASE clock - a whole role,
  or (Phase 7, ADR-0017) exactly the stored permission list. Nothing else - not the browser, not this server's
  clock - decides whether a grant still counts, and no background job is needed: an expired grant simply
  stops being found on the very next request. A malformed grant gives nothing and is left out (fail closed);
  it never takes anything away from the standing roles.
* get_onboarding_principal - ONLY POST /activation (step 3.5): an INVITED employee is let through, holding
  nothing but `self:activate`. It is deliberately not part of `Principal`, so no other route accepts it.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, NoReturn

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.service import Actor, ActorType, AuditEntry, Outcome, RequestMeta, record_separately
from app.auth.dependencies import get_verified_token
from app.auth.tokens import VerifiedToken
from app.authz.permissions import (
    PLATFORM_ADMIN_PERMISSIONS,
    Permission,
    grant_permissions,
    permissions_for_roles,
)
from app.db.dependencies import get_db_session
from app.db.models import Company, Employee, EmployeeRole, PlatformAdmin, PrivilegedAccessRequest
from app.db.tenant import set_tenant_context, set_user_context

ACCESS_DENIED = "Access denied"  # one message for every denial reason
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Elevation:
    """A temporary grant that counts RIGHT NOW: an approved request whose time is not over (database clock).

    Phase 6: a whole role (`role`). Phase 7 (ADR-0017): a stored permission list (`stored_permissions`, with
    `role` None). `permissions` is what the grant gives, decided ONCE here by `grant_permissions`: fail closed
    (a malformed grant gives nothing) and never expanded (nothing is ever added to a stored list)."""

    access_request_id: uuid.UUID
    role: str | None
    expires_at: datetime
    seconds_left: int  # measured by the database at the start of this request
    stored_permissions: tuple[str, ...] | None = None
    permissions: frozenset[Permission] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        # A database driver returns an array as a list: keep the grant immutable (and hashable).
        if isinstance(self.stored_permissions, list):
            object.__setattr__(self, "stored_permissions", tuple(self.stored_permissions))
        object.__setattr__(self, "permissions", grant_permissions(self.role, self.stored_permissions))

    def audit_tag(self, permission: Permission | None = None) -> dict[str, str | None]:
        """What every audit event of an action it authorised carries (requirement: exact attribution).

        Without `permission`: the Phase 6 tag `{access_request_id, role}` - unchanged. With it (ADR-0017
        Decision G): also the exact permission, which must be one this grant gives. A permission grant has no
        role, so it can only be tagged WITH the permission it authorised - otherwise the tag would not say
        what was allowed."""
        if permission is None:
            if self.role is None:
                raise ValueError("a permission grant is tagged with the permission it authorised")
            return {"access_request_id": str(self.access_request_id), "role": self.role}
        if permission not in self.permissions:
            raise ValueError("this grant does not give that permission")
        return {
            "access_request_id": str(self.access_request_id),
            "role": self.role,
            "permission": permission.value,
        }


@dataclass(frozen=True)
class TenantPrincipal:
    subject: uuid.UUID
    employee_id: uuid.UUID
    company_id: uuid.UUID
    roles: frozenset[str]  # STANDING roles only (employee_roles); temporary ones are in `elevations`
    elevations: tuple[Elevation, ...] = ()

    @property
    def standing_permissions(self) -> frozenset[Permission]:
        return permissions_for_roles(self.roles)

    @property
    def permissions(self) -> frozenset[Permission]:
        """Baseline + standing roles + exactly what each running grant gives (a role, or a stored list)."""
        return self.standing_permissions.union(*(e.permissions for e in self.elevations))

    def elevation_for(self, permission: Permission) -> Elevation | None:
        """The running grant that authorises `permission`; None when a standing role or the baseline does.
        A grant counts only if it explicitly gives `permission`; when several do, the first (soonest to end)
        is named."""
        if permission in self.standing_permissions:
            return None
        return next((e for e in self.elevations if permission in e.permissions), None)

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
        subject=token.subject,
        employee_id=employee.id,
        company_id=company.id,
        roles=frozenset(roles),
        elevations=await _running_elevations(session, company.id, employee.id),
    )
    request.state.principal = principal
    return principal


async def _running_elevations(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID
) -> tuple[Elevation, ...]:
    """Step 6 (Phase 6, Phase 7): approved temporary grants whose time is not over. `now()` is the DATABASE
    clock (the clock that wrote `expires_at`); an expired grant is simply not found - no job has to close it
    first. A grant that gives nothing - malformed in any way (`grant_permissions` logs why) - is left out, so
    it is neither usable nor shown as running (/me)."""
    rows = await session.execute(
        select(
            PrivilegedAccessRequest.id,
            PrivilegedAccessRequest.role,
            PrivilegedAccessRequest.permissions,
            PrivilegedAccessRequest.expires_at,
            func.ceil(func.extract("epoch", PrivilegedAccessRequest.expires_at - func.now())),
        )
        .where(
            PrivilegedAccessRequest.company_id == company_id,
            PrivilegedAccessRequest.employee_id == employee_id,
            PrivilegedAccessRequest.status == "approved",
            PrivilegedAccessRequest.expires_at > func.now(),
        )
        .order_by(PrivilegedAccessRequest.expires_at, PrivilegedAccessRequest.id)
    )
    elevations = []
    for request_id, role, stored_permissions, expires_at, seconds_left in rows:
        # The database refuses a malformed grant too (migrations 0007, 0008); never let one count anyway.
        elevation = Elevation(request_id, role, expires_at, int(seconds_left), stored_permissions)
        if elevation.permissions:
            elevations.append(elevation)
    return tuple(elevations)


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
