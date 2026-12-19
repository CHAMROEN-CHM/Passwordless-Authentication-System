"""AccessHub API v1. Every route declares its permission with require_permission(...) (deny by default)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app import repositories as repo
from app.api.v1 import schemas as s
from app.audit.service import RequestMeta
from app.authz.dependencies import note_elevation, require_permission, require_self_activation
from app.authz.permissions import Permission as P
from app.authz.permissions import Role
from app.authz.principal import OnboardingPrincipal, PlatformPrincipal, Principal, deny
from app.core.client_address import client_ip, rate_limit_network
from app.core.rate_limit import take_slot
from app.db.dependencies import get_db_session
from app.db.models import Department, Invitation
from app.services import (
    activation,
    companies,
    employees,
    invitations,
    passkeys,
    privileged_access,
    redemption,
)
from app.services.context import ServiceContext

router = APIRouter(prefix="/api/v1")
Session = Annotated[AsyncSession, Depends(get_db_session)]


def needs(permission: P):
    return Depends(require_permission(permission))


def _ctx(request: Request, session: AsyncSession, principal: Principal) -> ServiceContext:
    return ServiceContext.build(request, session, principal)


# =========================================================================== platform


@router.post("/platform/companies", status_code=201, response_model=s.CompanyOut, tags=["platform"])
async def create_company(
    body: s.CompanyCreate,
    request: Request,
    session: Session,
    principal: Principal = needs(P.PLATFORM_COMPANIES),
):
    return await companies.create_company(_ctx(request, session, principal), name=body.name, slug=body.slug)


@router.get("/platform/companies", response_model=list[s.CompanyOut], tags=["platform"])
async def list_companies(
    request: Request, session: Session, principal: Principal = needs(P.PLATFORM_COMPANIES)
):
    return await companies.list_companies(_ctx(request, session, principal))


@router.patch("/platform/companies/{company_id}", response_model=s.CompanyOut, tags=["platform"])
async def set_company_status(
    company_id: uuid.UUID,
    body: s.CompanyStatusUpdate,
    request: Request,
    session: Session,
    principal: Principal = needs(P.PLATFORM_COMPANIES),
):
    return await companies.set_company_status(_ctx(request, session, principal), company_id, body.status)


@router.post(
    "/platform/companies/{company_id}/admins",
    status_code=201,
    response_model=s.EmployeeOut,
    tags=["platform"],
)
async def bootstrap_company_admin(
    company_id: uuid.UUID,
    body: s.AdminBootstrap,
    request: Request,
    session: Session,
    principal: Principal = needs(P.PLATFORM_BOOTSTRAP_ADMIN),
):
    """Create the first company admin and e-mail their onboarding invitation (one transaction)."""
    return await companies.bootstrap_company_admin(
        _ctx(request, session, principal),
        company_id,
        email=body.email,
        first_name=body.first_name,
        last_name=body.last_name,
        mailer=request.app.state.mailer,
        settings=request.app.state.settings,
    )


# =========================================================================== self


@router.get("/me", response_model=s.MeOut, tags=["self"])
async def me(session: Session, principal: Principal = needs(P.SELF_READ)):
    """Your identity, roles and permissions. The portal uses permissions ONLY to hide buttons. `roles` are
    your standing roles; `elevations` are temporary grants running now (a role, Phase 6, or a permission
    list, Phase 7), already included in `permissions`. A grant that gives nothing is never listed."""
    permissions = sorted(p.value for p in principal.permissions)
    if isinstance(principal, PlatformPrincipal):
        return s.MeOut(type="platform_admin", roles=[], permissions=permissions)
    employee = await repo.get_employee(session, principal.company_id, principal.employee_id)
    company = await repo.get_company(session, principal.company_id)
    return s.MeOut(
        type="employee",
        employee=s.EmployeeOut.model_validate(employee),
        company=s.CompanyOut.model_validate(company),
        roles=sorted(principal.roles),
        permissions=permissions,
        elevations=[
            s.ElevationOut(
                access_request_id=e.access_request_id,
                role=e.role,
                permissions=sorted(p.value for p in e.permissions),
                expires_at=e.expires_at,
                seconds_left=e.seconds_left,
            )
            for e in principal.elevations
        ],
    )


# =========================================================================== company


@router.get("/company", response_model=s.CompanyOut, tags=["company"])
async def get_company(request: Request, session: Session, principal: Principal = needs(P.COMPANY_READ)):
    return await repo.get_company(session, _ctx(request, session, principal).tenant.company_id)


@router.patch("/company", response_model=s.CompanyOut, tags=["company"])
async def update_company(
    body: s.CompanyUpdate, request: Request, session: Session, principal: Principal = needs(P.COMPANY_UPDATE)
):
    ctx = _ctx(request, session, principal)
    company = await repo.get_company(session, ctx.tenant.company_id)
    if company.name != body.name:
        old, company.name = company.name, body.name
        await ctx.audit(
            "company.updated",
            company_id=company.id,
            target_type="company",
            target_id=company.id,
            details={"changed": {"name": {"old": old, "new": body.name}}},
        )
        await session.commit()
    return company


# =========================================================================== departments


@router.get("/departments", response_model=list[s.DepartmentOut], tags=["departments"])
async def list_departments(
    request: Request, session: Session, principal: Principal = needs(P.DEPARTMENT_READ)
):
    return await repo.list_departments(session, _ctx(request, session, principal).tenant.company_id)


@router.post("/departments", status_code=201, response_model=s.DepartmentOut, tags=["departments"])
async def create_department(
    body: s.DepartmentIn,
    request: Request,
    session: Session,
    principal: Principal = needs(P.DEPARTMENT_MANAGE),
):
    ctx = _ctx(request, session, principal)
    department = Department(company_id=ctx.tenant.company_id, name=body.name)
    session.add(department)
    try:
        await session.flush()
    except IntegrityError:
        ctx.conflict("A department with this name already exists")
    await ctx.audit(
        "department.created",
        company_id=department.company_id,
        target_type="department",
        target_id=department.id,
        details={"name": body.name},
    )
    await session.commit()
    return department


@router.patch("/departments/{department_id}", response_model=s.DepartmentOut, tags=["departments"])
async def rename_department(
    department_id: uuid.UUID,
    body: s.DepartmentIn,
    request: Request,
    session: Session,
    principal: Principal = needs(P.DEPARTMENT_MANAGE),
):
    ctx = _ctx(request, session, principal)
    department = await repo.get_department(session, ctx.tenant.company_id, department_id)
    if department is None:
        ctx.not_found()
    old, department.name = department.name, body.name
    try:
        await session.flush()
    except IntegrityError:
        ctx.conflict("A department with this name already exists")
    await ctx.audit(
        "department.updated",
        company_id=department.company_id,
        target_type="department",
        target_id=department.id,
        details={"changed": {"name": {"old": old, "new": body.name}}},
    )
    await session.commit()
    return department


@router.delete("/departments/{department_id}", status_code=204, tags=["departments"])
async def delete_department(
    department_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.DEPARTMENT_MANAGE),
):
    ctx = _ctx(request, session, principal)
    department = await repo.get_department(session, ctx.tenant.company_id, department_id)
    if department is None:
        ctx.not_found()
    await session.delete(department)
    try:
        await session.flush()
    except IntegrityError:
        ctx.conflict("Department still has employees")
    await ctx.audit(
        "department.deleted",
        company_id=department.company_id,
        target_type="department",
        target_id=department.id,
        details={"name": department.name},
    )
    await session.commit()
    return Response(status_code=204)


# =========================================================================== employees


@router.get(
    "/employees", response_model=list[s.EmployeeOut] | list[s.EmployeeDirectoryOut], tags=["employees"]
)
async def list_employees(
    request: Request,
    session: Session,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: Principal = needs(P.EMPLOYEE_READ_DIRECTORY),
):
    ctx = _ctx(request, session, principal)
    tenant = ctx.tenant
    full = P.EMPLOYEE_READ in tenant.permissions  # HR/IT/admins: everyone, full record
    rows = await repo.list_employees(
        session, tenant.company_id, only_active=not full, limit=limit, offset=offset
    )
    # Phase 6: when only a temporary role shows the full list, the read is recorded under that grant.
    if full and note_elevation(request, principal, P.EMPLOYEE_READ):
        await privileged_access.record_privileged_read(
            ctx, "employee.listed", details={"count": len(rows), "offset": offset}
        )
    model = s.EmployeeOut if full else s.EmployeeDirectoryOut
    return [model.model_validate(e) for e in rows]


@router.get(
    "/employees/{employee_id}", response_model=s.EmployeeOut | s.EmployeeDirectoryOut, tags=["employees"]
)
async def get_employee(
    employee_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.EMPLOYEE_READ_DIRECTORY),
):
    ctx = _ctx(request, session, principal)
    employee = await employees.load_target(ctx, employee_id)
    if P.EMPLOYEE_READ in ctx.tenant.permissions:
        if note_elevation(request, principal, P.EMPLOYEE_READ):  # Phase 6: as in list_employees
            await privileged_access.record_privileged_read(
                ctx, "employee.viewed", target_type="employee", target_id=employee.id
            )
        return s.EmployeeOut.model_validate(employee)
    if employee.status != "active":
        ctx.not_found()  # the directory only shows active colleagues
    return s.EmployeeDirectoryOut.model_validate(employee)


@router.post("/employees", status_code=201, response_model=s.EmployeeOut, tags=["employees"])
async def create_employee(
    body: s.EmployeeCreate,
    request: Request,
    session: Session,
    principal: Principal = needs(P.EMPLOYEE_CREATE),
):
    ctx = _ctx(request, session, principal)
    company = await repo.get_company(session, ctx.tenant.company_id)
    return await employees.create_employee(
        ctx,
        company,
        email=body.email,
        first_name=body.first_name,
        last_name=body.last_name,
        job_title=body.job_title,
        department_id=body.department_id,
    )


@router.patch("/employees/{employee_id}", response_model=s.EmployeeOut, tags=["employees"])
async def update_employee(
    employee_id: uuid.UUID,
    body: s.EmployeeUpdate,
    request: Request,
    session: Session,
    principal: Principal = needs(P.EMPLOYEE_UPDATE),
):
    return await employees.update_employee(_ctx(request, session, principal), employee_id, body.changes())


@router.post("/employees/{employee_id}/suspend", response_model=s.EmployeeOut, tags=["employees"])
async def suspend_employee(
    employee_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.EMPLOYEE_SUSPEND),
):
    return await employees.suspend_employee(_ctx(request, session, principal), employee_id)


@router.post("/employees/{employee_id}/reactivate", response_model=s.EmployeeOut, tags=["employees"])
async def reactivate_employee(
    employee_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.EMPLOYEE_REACTIVATE),
):
    return await employees.reactivate_employee(_ctx(request, session, principal), employee_id)


@router.post("/employees/{employee_id}/offboard", response_model=s.EmployeeOut, tags=["employees"])
async def offboard_employee(
    employee_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.EMPLOYEE_OFFBOARD),
):
    return await employees.offboard_employee(_ctx(request, session, principal), employee_id)


# =========================================================================== roles


@router.get("/employees/{employee_id}/roles", response_model=s.RolesOut, tags=["roles"])
async def list_roles(
    employee_id: uuid.UUID, request: Request, session: Session, principal: Principal = needs(P.ROLE_READ)
):
    ctx = _ctx(request, session, principal)
    employee = await employees.load_target(ctx, employee_id)
    roles = (await repo.roles_of(session, employee.company_id, [employee.id]))[employee.id]
    await privileged_access.record_privileged_read(
        ctx, "role.listed", target_type="employee", target_id=employee.id
    )
    return s.RolesOut(employee_id=employee.id, roles=sorted(roles))


@router.put("/employees/{employee_id}/roles/{role}", response_model=s.RolesOut, tags=["roles"])
async def grant_role(
    employee_id: uuid.UUID,
    role: Role,
    request: Request,
    session: Session,
    principal: Principal = needs(P.ROLE_ASSIGN),
):
    roles = await employees.grant_role(_ctx(request, session, principal), employee_id, role)
    return s.RolesOut(employee_id=employee_id, roles=sorted(roles))


@router.delete("/employees/{employee_id}/roles/{role}", response_model=s.RolesOut, tags=["roles"])
async def revoke_role(
    employee_id: uuid.UUID,
    role: Role,
    request: Request,
    session: Session,
    principal: Principal = needs(P.ROLE_ASSIGN),
):
    roles = await employees.revoke_role(_ctx(request, session, principal), employee_id, role)
    return s.RolesOut(employee_id=employee_id, roles=sorted(roles))


# =========================================================================== invitations


def _invitation_out(invitation: Invitation) -> s.InvitationOut:
    out = s.InvitationOut.model_validate(invitation)
    return out.model_copy(update={"status": invitations.effective_status(invitation)})


@router.post(
    "/employees/{employee_id}/invitations",
    status_code=201,
    response_model=s.InvitationOut,
    tags=["invitations"],
)
async def create_invitation(
    employee_id: uuid.UUID,
    request: Request,
    session: Session,
    body: s.InvitationCreate | None = None,
    principal: Principal = needs(P.EMPLOYEE_INVITE),
):
    """Create and e-mail an onboarding invitation (revokes the employee's older open one)."""
    invitation = await invitations.create_invitation(
        _ctx(request, session, principal),
        employee_id,
        mailer=request.app.state.mailer,
        settings=request.app.state.settings,
    )
    return _invitation_out(invitation)


@router.get(
    "/employees/{employee_id}/invitations", response_model=list[s.InvitationOut], tags=["invitations"]
)
async def list_invitations(
    employee_id: uuid.UUID,
    request: Request,
    session: Session,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: Principal = needs(P.EMPLOYEE_INVITE),
):
    ctx = _ctx(request, session, principal)
    rows = await invitations.list_invitations(ctx, employee_id, limit=limit, offset=offset)
    await privileged_access.record_privileged_read(
        ctx, "invitation.listed", target_type="employee", target_id=employee_id, details={"count": len(rows)}
    )
    return [_invitation_out(i) for i in rows]


@router.delete(
    "/employees/{employee_id}/invitations/{invitation_id}",
    response_model=s.InvitationOut,
    tags=["invitations"],
)
async def revoke_invitation(
    employee_id: uuid.UUID,
    invitation_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.EMPLOYEE_INVITE),
):
    """Revoke an open invitation. Repeating it is harmless (returns the revoked invitation)."""
    invitation = await invitations.revoke_invitation(
        _ctx(request, session, principal), employee_id, invitation_id
    )
    return _invitation_out(invitation)


# =========================================================================== PUBLIC: invitation redemption
# The ONLY public /api/v1 route (explicit allowlist in tests/unit/test_route_guards.py). No login: the
# requester holds just the token from the e-mail link. Decision D7: rate-limited, one generic answer.

REDEEM_BODY_LIMIT = 1024  # bytes; a real body is about 60
TOO_MANY_ATTEMPTS = "Too many attempts. Please wait a minute and try again."


async def limit_redeem_attempts(request: Request) -> None:
    """Counts EVERY attempt (valid or not) per client address, before the request body is even read."""
    settings = request.app.state.settings
    window = settings.redeem_rate_limit_window_seconds
    network = rate_limit_network(client_ip(request, settings.trusted_proxy_networks))
    allowed = await take_slot(
        request.app.state.session_factory,
        f"invitation_redeem:{network}",
        limit=settings.redeem_rate_limit_attempts,
        window=timedelta(seconds=window),
    )
    if not allowed:
        raise HTTPException(429, detail=TOO_MANY_ATTEMPTS, headers={"Retry-After": str(window)})


async def _small_body(request: Request) -> bytes:
    chunks, size = [], 0
    async for chunk in request.stream():  # stop reading as soon as the limit is passed
        size += len(chunk)
        if size > REDEEM_BODY_LIMIT:
            raise HTTPException(413, detail="Request body too large")
        chunks.append(chunk)
    return b"".join(chunks)


@router.post(
    "/invitations/redeem",
    response_model=s.RedeemOut,
    tags=["invitations"],
    dependencies=[Depends(limit_redeem_attempts)],
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": s.InvitationRedeem.model_json_schema()}},
        }
    },
)
async def redeem_invitation(request: Request, session: Session):
    """PUBLIC. Redeem an invitation token (from the link's URL fragment, sent only after the person clicks).
    Every invalid link - unknown, modified, used, expired, revoked, inconsistent - gets the same 410."""
    body = await _small_body(request)
    try:
        payload = s.InvitationRedeem.model_validate_json(body)
    except ValidationError:
        # Deliberately not echoing the input back: it may contain a token.
        raise HTTPException(422, detail='Expected a JSON body {"token": "..."}') from None
    try:
        result = await redemption.redeem(
            session,
            token=payload.token,
            keycloak=request.app.state.keycloak_admin,
            settings=request.app.state.settings,
            session_factory=request.app.state.session_factory,
            meta=RequestMeta.from_request(request),
        )
    except redemption.InvitationGone:
        raise HTTPException(410, detail=redemption.GONE) from None
    except redemption.TryLater:
        raise HTTPException(503, detail=redemption.TRY_LATER) from None
    return s.RedeemOut(next_step=result.next_step)


# =========================================================================== activation (step 3.5)


@router.post("/activation", response_model=s.ActivationOut, tags=["self"])
async def activate(
    request: Request,
    session: Session,
    principal: OnboardingPrincipal = Depends(require_self_activation()),  # noqa: B008
):
    """Finish your OWN onboarding: the one route an invited employee may call.

    Takes NO body - who you are comes from the verified token, everything else from our database and a
    live Keycloak check. 200: active (or already was). 409: a code about your own onboarding state
    (`invitation_not_redeemed`, `activation_window_expired`, `sign_in_again`, `passkey_missing`,
    `account_needs_review`). 503: Keycloak or the database failed, nothing changed."""
    if (await _small_body(request)).strip() not in (b"", b"{}"):
        raise HTTPException(422, detail="This endpoint takes no request body")
    try:
        await activation.activate(
            session,
            principal,
            keycloak=request.app.state.keycloak_admin,
            session_factory=request.app.state.session_factory,
            meta=RequestMeta.from_request(request),
        )
    except activation.ActivationRefused as exc:
        raise HTTPException(409, detail=exc.code) from None
    except activation.TryLater:
        raise HTTPException(503, detail=activation.TRY_LATER) from None
    except activation.NoLongerAllowed as exc:
        await deny(
            request,
            session,
            action="auth.inactive_account",
            reason=exc.reason,
            actor=principal.actor,
            company_id=principal.company_id,
        )
    return s.ActivationOut(status="active")


# =========================================================================== passkeys (step 3.7)


def _passkey_out(passkey) -> s.PasskeyOut:
    return s.PasskeyOut(id=passkey.id, label=passkey.label, created_at=passkey.created_at)


@router.get("/me/passkeys", response_model=list[s.PasskeyOut], tags=["self"])
async def list_my_passkeys(request: Request, session: Session, principal: Principal = needs(P.SELF_READ)):
    """Your OWN passkeys (public metadata, live from Keycloak). No id can be named: who you are comes from the
    token and your own employee row."""
    return [_passkey_out(p) for p in await passkeys.list_my_passkeys(_ctx(request, session, principal))]


@router.post("/me/passkeys/sync", response_model=s.PasskeySyncOut, tags=["self"])
async def sync_my_passkeys(
    request: Request, session: Session, principal: Principal = needs(P.SELF_MANAGE_PASSKEYS)
):
    """After adding a passkey on Keycloak's page: record new ones (audit + e-mail to you), mark vanished
    ones."""
    result = await passkeys.sync_my_passkeys(
        _ctx(request, session, principal),
        mailer=request.app.state.mailer,
        settings=request.app.state.settings,
    )
    return s.PasskeySyncOut(
        passkeys=[_passkey_out(p) for p in result.passkeys], added=result.added, removed=result.removed
    )


@router.delete("/me/passkeys/{credential_id}", status_code=204, tags=["self"])
async def remove_my_passkey(
    credential_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.SELF_MANAGE_PASSKEYS),
):
    """Remove one of YOUR passkeys. Needs a sign-in under 5 minutes old (else 401, RFC 9470 step-up); another
    person's id is 404; your last passkey cannot be removed (409)."""
    await passkeys.remove_my_passkey(
        _ctx(request, session, principal),
        str(credential_id),
        mailer=request.app.state.mailer,
        settings=request.app.state.settings,
    )
    return Response(status_code=204)


@router.get("/employees/{employee_id}/passkeys", response_model=list[s.PasskeyOut], tags=["passkeys"])
async def list_employee_passkeys(
    employee_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.CREDENTIAL_READ),
):
    """Passkey METADATA of an employee of your company (company admin, IT)."""
    ctx = _ctx(request, session, principal)
    listed = await passkeys.list_employee_passkeys(ctx, employee_id)
    await privileged_access.record_privileged_read(
        ctx,
        "credential.listed",
        target_type="employee",
        target_id=employee_id,
        details={"count": len(listed)},
    )
    return [_passkey_out(p) for p in listed]


@router.post("/employees/{employee_id}/passkeys/reset", response_model=s.PasskeyResetOut, tags=["passkeys"])
async def reset_employee_passkeys(
    employee_id: uuid.UUID,
    body: s.PasskeyResetIn,
    request: Request,
    session: Session,
    principal: Principal = needs(P.CREDENTIAL_RESET),
):
    """The audited IT passkey reset (section 8): step-up, R2/R3/R4, verification record; Keycloak locked
    and every passkey deleted first, then `invited` and a new invitation to the e-mail on record, plus a
    notice e-mail."""
    result = await passkeys.reset_employee_passkeys(
        _ctx(request, session, principal),
        employee_id,
        reason=body.reason,
        verification_method=body.verification_method,
        ticket_reference=body.ticket_reference,
        mailer=request.app.state.mailer,
        settings=request.app.state.settings,
    )
    return s.PasskeyResetOut(
        status="invited",
        passkeys_removed=result.passkeys_removed,
        invitation_expires_at=result.invitation_expires_at,
    )


# =========================================================================== privileged access (Phase 6)
# Basic PAM (ADR-0009): temporary hr_manager / it_admin with another person's approval. Requests are the
# caller's OWN (no employee id can be named); administrators decide, but never on their own request.


@router.post(
    "/me/privileged-access-requests",
    status_code=201,
    response_model=s.AccessRequestOut,
    tags=["privileged-access"],
)
async def request_privileged_access(
    body: s.AccessRequestCreate,
    request: Request,
    session: Session,
    principal: Principal = needs(P.PRIVILEGED_REQUEST),
):
    """Ask for temporary access for yourself: a whole role, or (Phase 7) specific permissions - the server
    adds the companions they need and stores the final list. 422: a bad body (both or neither of `role` /
    `permissions`, an empty list, a repeated, unknown or forbidden permission, HR-only and IT-only
    permissions mixed). 409: `access_already_covered` (your standing roles already give all of it),
    `access_request_open` (one open request at a time), `requester_not_active`, `company_not_active`."""
    return await privileged_access.request_access(
        _ctx(request, session, principal),
        role=Role(body.role) if body.role is not None else None,
        permissions=body.permissions,
        duration_minutes=body.duration_minutes,
        reason=body.reason,
    )


@router.get(
    "/me/privileged-access-requests", response_model=list[s.AccessRequestOut], tags=["privileged-access"]
)
async def list_my_privileged_access_requests(
    request: Request,
    session: Session,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: Principal = needs(P.PRIVILEGED_REQUEST),
):
    return await privileged_access.list_my_requests(
        _ctx(request, session, principal), limit=limit, offset=offset
    )


@router.post(
    "/me/privileged-access-requests/{request_id}/cancel",
    response_model=s.AccessRequestOut,
    tags=["privileged-access"],
)
async def cancel_my_privileged_access_request(
    request_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.PRIVILEGED_REQUEST),
):
    """Withdraw your pending request, or end your running temporary role now. Anyone else's id: 404."""
    return await privileged_access.cancel_my_request(_ctx(request, session, principal), request_id)


@router.get(
    "/privileged-access-requests", response_model=list[s.AccessRequestOut], tags=["privileged-access"]
)
async def list_privileged_access_requests(
    request: Request,
    session: Session,
    state: Literal["open", "all"] = "open",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: Principal = needs(P.PRIVILEGED_APPROVE),
):
    """Your company's requests: `open` = still pending, or running now (judged by the database clock)."""
    return await privileged_access.list_company_requests(
        _ctx(request, session, principal), open_only=state == "open", limit=limit, offset=offset
    )


@router.post(
    "/privileged-access-requests/{request_id}/approve",
    response_model=s.AccessRequestOut,
    tags=["privileged-access"],
)
async def approve_privileged_access_request(
    request_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.PRIVILEGED_APPROVE),
):
    """Needs a passkey sign-in under 5 minutes old (else 401, RFC 9470 step-up). Your own request: 403."""
    return await privileged_access.approve(_ctx(request, session, principal), request_id)


@router.post(
    "/privileged-access-requests/{request_id}/reject",
    response_model=s.AccessRequestOut,
    tags=["privileged-access"],
)
async def reject_privileged_access_request(
    request_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.PRIVILEGED_APPROVE),
):
    return await privileged_access.reject(_ctx(request, session, principal), request_id)


@router.post(
    "/privileged-access-requests/{request_id}/revoke",
    response_model=s.AccessRequestOut,
    tags=["privileged-access"],
)
async def revoke_privileged_access(
    request_id: uuid.UUID,
    request: Request,
    session: Session,
    principal: Principal = needs(P.PRIVILEGED_APPROVE),
):
    """End a running temporary role now: it stops counting on the holder's very next request."""
    return await privileged_access.revoke(_ctx(request, session, principal), request_id)


@router.get(
    "/audit-events/privileged", response_model=list[s.PrivilegedActivityOut], tags=["privileged-access"]
)
async def list_privileged_activity(
    request: Request,
    session: Session,
    access_request_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: Principal = needs(P.AUDIT_READ_PRIVILEGED),
):
    """E6, read-only: your company's privileged activity - request lifecycle events and every action done
    under a temporary role, each with the exact request that authorised it. Newest first."""
    return await privileged_access.privileged_activity(
        _ctx(request, session, principal), access_request_id=access_request_id, limit=limit, offset=offset
    )
