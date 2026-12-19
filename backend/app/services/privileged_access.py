"""Basic privileged access management (Phase 6, ADR-0009): temporary roles with approval, expiry and audit.

Phase 7 (ADR-0017): instead of a whole role, an employee may ask for SPECIFIC permissions. The list is
checked by `final_permission_grant` (only elevatable permissions, one family, no duplicates), completed with
the companions it needs, and that FINAL list is what is stored, shown to the approver, approved as a whole
(never in part) and - while it runs - given, exactly: nothing is added to it later. Everything below applies
to both kinds.

An active employee asks for `hr_manager` or `it_admin` for 15, 30, 60, 120 or 240 minutes and says why. An
ACTIVE company administrator who is NOT the requester approves it - after a fresh passkey sign-in (step-up) -
or rejects it. From the approval until `expires_at` the requester simply HAS that role in addition to their
standing roles: `get_principal` reads approved, unexpired grants on every request with the database clock, so
nothing in Keycloak changes and no background job is needed. The requester can withdraw a pending request or
end a running grant early; an administrator can revoke a running grant at any time. Suspending, offboarding
or resetting the passkeys of the requester (and suspending the whole company) cancels pending requests and
ends running grants in the same transaction.

Rules (each also enforced by the database, migration 0007):
* only `hr_manager` and `it_admin` can be temporary, never `company_admin` (decision Q2);
* nobody decides their own request; the decider is an active company admin of the same company;
* at most one open (pending or running) request per employee - every action has exactly one grant behind it;
* a pending request expires after 24 hours; a grant ends at decided_at + its duration; all by the DB clock.

Audit (same transaction as the change): `privileged_access.requested | approved | rejected | cancelled |
revoked | expired`, with the request id as target and `role` / `permissions` in the details (one of the two is
null). Every OTHER event recorded while a temporary grant is what authorises the request carries
`details.elevation` - the request id and the exact permission (app/authz/dependencies.py,
app/audit/service.py) - and a READ that only a temporary grant allows writes one event of its own
(`record_privileged_read`).

Lock order (ADR-0014): company -> employee -> request. The requester's own actions take the employee row,
then the request. An administrator's decision takes the company row first: every change that can take a
company admin's rights away (role revocation, suspension, offboarding, passkey reset) takes it too, so a
decision never interleaves with the removal of the decider's own rights.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError

from app import repositories as repo
from app.audit.service import Actor, ActorType, AuditEntry, Outcome, record
from app.authz.permissions import (
    ELEVATABLE_ROLES,
    ROLE_PERMISSIONS,
    Permission,
    PermissionRequestError,
    Role,
    final_permission_grant,
    grant_permissions,
    permissions_for_roles,
)
from app.db.models import Employee
from app.db.tenant import set_tenant_context, set_user_context
from app.services.context import ServiceContext
from app.services.step_up import require_recent_authentication

logger = logging.getLogger(__name__)

TARGET = "privileged_access_request"
DURATIONS_MINUTES = (15, 30, 60, 120, 240)  # decision Q4; the database CHECK allows exactly these

# 409 `detail` codes; the portal turns each into its own fixed sentence.
ALREADY_COVERED = "access_already_covered"  # the requester's standing roles already give everything it would
REQUEST_OPEN = "access_request_open"  # one open request per employee
REQUEST_EXPIRED = "access_request_expired"  # its time ran out before this decision
NOT_PENDING = "access_request_not_pending"  # already decided, withdrawn or closed
NOT_RUNNING = "access_not_running"  # revoke: there is no running grant to end
REQUESTER_NOT_ACTIVE = "requester_not_active"
COMPANY_NOT_ACTIVE = "company_not_active"
DECISION_REFUSED = "access_decision_refused"  # the database refused it (e.g. the decider lost admin rights)

# Lifecycle reasons (migration 0007's close_reason values).
REQUESTER = "requester"
ADMINISTRATOR = "administrator"
EMPLOYEE_SUSPENDED = "employee_suspended"
EMPLOYEE_OFFBOARDED = "employee_offboarded"
PASSKEYS_RESET = "passkeys_reset"
COMPANY_SUSPENDED = "company_suspended"


@dataclass(frozen=True)
class AccessRequestView:
    """One request as the API shows it. `status` is the EFFECTIVE status (an over-time request reads
    'expired'); `seconds_left` is measured by the database and set only while the grant is running."""

    id: uuid.UUID
    employee_id: uuid.UUID
    requester_name: str
    requester_email: str
    role: str | None  # a role request (Phase 6)
    permissions: list[str] | None  # a permission request (Phase 7): the STORED final list
    granted_permissions: list[str]  # what it gives once approved - exactly; empty only for a malformed row
    duration_minutes: int
    reason: str
    status: str
    requested_at: datetime
    pending_until: datetime
    decided_by_name: str | None
    decided_at: datetime | None
    expires_at: datetime | None
    seconds_left: int | None
    closed_by_name: str | None
    closed_at: datetime | None
    close_reason: str | None


@dataclass(frozen=True)
class ActivityView:
    id: uuid.UUID
    occurred_at: datetime
    action: str
    outcome: str
    reason: str | None
    actor_type: str
    actor_id: uuid.UUID | None
    actor_name: str | None
    target_type: str | None
    target_id: uuid.UUID | None
    access_request_id: uuid.UUID | None
    role: str | None
    permission: str | None
    under_temporary_role: bool


def _name(first: str | None, last: str | None) -> str | None:
    return f"{first} {last}" if first is not None else None


def _grant(request: Any) -> frozenset[Permission]:
    """What this request gives once approved - computed by the SAME rule the principal uses (fail closed)."""
    return grant_permissions(request.role, request.permissions)


def _view(row: Any) -> AccessRequestView:
    request = row[0]
    return AccessRequestView(
        id=request.id,
        employee_id=request.employee_id,
        requester_name=f"{row.requester_first_name} {row.requester_last_name}",
        requester_email=row.requester_email,
        role=request.role,
        permissions=list(request.permissions) if request.permissions is not None else None,
        granted_permissions=sorted(p.value for p in _grant(request)),
        duration_minutes=request.duration_minutes,
        reason=request.reason,
        status=row.effective_status,
        requested_at=request.requested_at,
        pending_until=row.pending_until,
        decided_by_name=_name(row.decider_first_name, row.decider_last_name),
        decided_at=request.decided_at,
        expires_at=request.expires_at,
        seconds_left=int(row.seconds_left) if row.seconds_left is not None else None,
        closed_by_name=_name(row.closer_first_name, row.closer_last_name),
        closed_at=request.closed_at,
        close_reason=request.close_reason,
    )


async def _view_of(ctx: ServiceContext, company_id: uuid.UUID, request_id: uuid.UUID) -> AccessRequestView:
    rows = await repo.access_request_views(ctx.session, company_id, request_id=request_id, limit=1)
    if not rows:  # cannot happen inside the request's own company; fail closed
        ctx.not_found()
    return _view(rows[0])


def _adds_nothing(grant: frozenset[Permission], standing_roles: set[str]) -> bool:
    """Would this grant add nothing to the standing roles (and the baseline)? Compared as permission sets,
    so a role request and a permission request are judged alike."""
    return grant <= permissions_for_roles(standing_roles)


def _what(request: Any) -> dict[str, Any]:
    """The audit details naming what a request is for: its role or its stored permission list (one is
    null)."""
    return {"role": request.role, "permissions": request.permissions}


async def _decide(ctx: ServiceContext, request: Any, **change: Any) -> None:
    """A decision / revocation by an administrator. The trigger re-checks it (an ACTIVE company admin, never
    the requester, in time); if the database refuses, nothing changed: 409."""
    try:
        await repo.change_access_request(ctx.session, request.company_id, request.id, **change)
    except IntegrityError:
        await ctx.session.rollback()
        ctx.conflict(DECISION_REFUSED)


async def _audit(
    ctx: ServiceContext, action: str, company_id: uuid.UUID, request_id: uuid.UUID, details: dict[str, Any]
) -> None:
    await ctx.audit(action, company_id=company_id, target_type=TARGET, target_id=request_id, details=details)


async def _store_expiries(ctx: ServiceContext, company_id: uuid.UUID, employee_id: uuid.UUID | None) -> None:
    """Lazily write 'expired' on open requests whose time is over (database clock). Nobody DID this, so the
    event's actor is the system - and it carries no elevation tag, even when the API request that noticed it
    runs under someone's temporary role: no grant authorised an expiry. Their grants already stopped
    counting at expires_at - this only records it."""
    meta = replace(ctx.meta, elevation=None)
    for request_id, owner_id, role, permissions, was_running in await repo.expire_access_requests(
        ctx.session, company_id, employee_id
    ):
        await record(
            ctx.session,
            AuditEntry(
                "privileged_access.expired",
                Outcome.SUCCESS,
                Actor(ActorType.SYSTEM),
                company_id=company_id,
                target_type=TARGET,
                target_id=request_id,
                details={
                    "employee_id": owner_id,
                    "role": role,
                    "permissions": permissions,
                    "was": "grant" if was_running else "pending",
                },
            ),
            meta,
        )


# --------------------------------------------------------------------------- the requester


async def request_access(
    ctx: ServiceContext,
    *,
    role: Role | None = None,
    permissions: list[str] | None = None,
    duration_minutes: int,
    reason: str,
) -> AccessRequestView:
    """A role request (Phase 6) or a permission request (Phase 7) - exactly one. A permission list is
    checked again here (the schema did it first) and completed with its companions; the FINAL list is
    stored, so the approver approves exactly what will be given."""
    tenant = ctx.tenant
    if (role is None) == (permissions is None):
        raise ValueError("a request is for a role or for permissions - exactly one")
    if (role is not None and role not in ELEVATABLE_ROLES) or duration_minutes not in DURATIONS_MINUTES:
        # The request schema already refuses these (422); never reached through the API.
        raise ValueError("not a role or duration that can be requested")
    stored: list[str] | None = None
    if role is not None:
        grant = ROLE_PERMISSIONS[role]
    else:
        try:
            grant = final_permission_grant(permissions)
        except PermissionRequestError as refused:  # the schema refuses these first (422)
            raise HTTPException(422, detail=refused.code) from None
        stored = sorted(p.value for p in grant)
    me = await repo.lock_employee(ctx.session, tenant.company_id, tenant.employee_id)
    if me is None or me.status != "active":  # suspended / offboarded since this request began
        ctx.conflict(REQUESTER_NOT_ACTIVE)
    company = await repo.get_company(ctx.session, me.company_id)  # read after the lock: the current status
    if company is None or company.status != "active":
        ctx.conflict(COMPANY_NOT_ACTIVE)
    standing = (await repo.roles_of(ctx.session, me.company_id, [me.id]))[me.id]
    if _adds_nothing(grant, standing):  # a PARTLY covered request is fine: it still adds something
        ctx.conflict(ALREADY_COVERED)
    await _store_expiries(ctx, me.company_id, me.id)
    if await repo.has_open_access_request(ctx.session, me.company_id, me.id):
        ctx.conflict(REQUEST_OPEN)
    try:
        created = await repo.add_access_request(
            ctx.session,
            company_id=me.company_id,
            employee_id=me.id,
            role=role.value if role is not None else None,
            permissions=stored,
            duration_minutes=duration_minutes,
            reason=reason,
        )
    except IntegrityError:  # the one-open-request index (cannot race: the employee row is locked)
        await ctx.session.rollback()
        ctx.conflict(REQUEST_OPEN)
    details: dict[str, Any] = {"employee_id": me.id, "role": created.role}
    if permissions is not None:
        details["requested_permissions"] = sorted(permissions)  # what was asked, before the companions
    details |= {"permissions": created.permissions, "duration_minutes": duration_minutes, "reason": reason}
    await _audit(ctx, "privileged_access.requested", me.company_id, created.id, details)
    view = await _view_of(ctx, me.company_id, created.id)
    await ctx.session.commit()
    return view


async def list_my_requests(ctx: ServiceContext, *, limit: int, offset: int) -> list[AccessRequestView]:
    tenant = ctx.tenant
    rows = await repo.access_request_views(
        ctx.session, tenant.company_id, employee_id=tenant.employee_id, limit=limit, offset=offset
    )
    return [_view(r) for r in rows]


async def cancel_my_request(ctx: ServiceContext, request_id: uuid.UUID) -> AccessRequestView:
    """Withdraw your pending request, or end your running grant now. Repeating it changes nothing."""
    tenant = ctx.tenant
    found = await repo.get_access_request(
        ctx.session, tenant.company_id, request_id, employee_id=tenant.employee_id
    )
    if found is None:
        ctx.not_found()  # unknown, someone else's, or another company's: the same answer
    me = await repo.lock_employee(ctx.session, tenant.company_id, tenant.employee_id)
    request = await repo.lock_access_request(ctx.session, tenant.company_id, request_id)
    if me is None or request is None:  # cannot happen inside the caller's own company; fail closed
        ctx.not_found()
    if request.status in repo.OPEN_ACCESS_REQUEST_STATUSES and await repo.access_request_is_over(
        ctx.session, request.company_id, request.id
    ):
        await _store_expiries(ctx, request.company_id, me.id)
    elif request.status == "pending":
        await repo.change_access_request(
            ctx.session,
            request.company_id,
            request.id,
            from_status="pending",
            to_status="cancelled",
            closed_by=me.id,
            close_reason=REQUESTER,
        )
        await _audit(
            ctx,
            "privileged_access.cancelled",
            request.company_id,
            request.id,
            {"employee_id": me.id, **_what(request), "reason": REQUESTER},
        )
    elif request.status == "approved":
        await repo.change_access_request(
            ctx.session,
            request.company_id,
            request.id,
            from_status="approved",
            to_status="revoked",
            closed_by=me.id,
            close_reason=REQUESTER,
        )
        await _audit(
            ctx,
            "privileged_access.revoked",
            request.company_id,
            request.id,
            {"employee_id": me.id, **_what(request), "reason": REQUESTER},
        )
    view = await _view_of(ctx, request.company_id, request.id)
    await ctx.session.commit()
    return view


# --------------------------------------------------------------------------- company administrators


async def list_company_requests(
    ctx: ServiceContext, *, open_only: bool, limit: int, offset: int
) -> list[AccessRequestView]:
    rows = await repo.access_request_views(
        ctx.session, ctx.tenant.company_id, open_only=open_only, limit=limit, offset=offset
    )
    return [_view(r) for r in rows]


async def _decision_target(ctx: ServiceContext, request_id: uuid.UUID, rule: str):
    """The request through the tenant filter (404 for unknown or foreign ids), never the caller's own
    (403)."""
    tenant = ctx.tenant
    found = await repo.get_access_request(ctx.session, tenant.company_id, request_id)
    if found is None:
        ctx.not_found()
    if found.employee_id == tenant.employee_id:
        await ctx.violation(rule, company_id=found.company_id, target_id=found.id)
    return found


async def _lock_for_decision(ctx: ServiceContext, found) -> tuple[Employee, Any]:
    """Company row, requester row, then the request row (lock order), with fresh values. The company lock
    makes a decision wait for - or hold off - any change that could take the DECIDER's admin rights away
    (they all lock the company first), so the trigger's "active company admin" check reads the decider's
    final state. It also keeps this transaction from deadlocking with a company suspension, which locks
    every employee row. An over-time request is recorded as expired and committed, then the decision is
    refused (409)."""
    await repo.lock_company(ctx.session, found.company_id)
    requester = await repo.lock_employee(ctx.session, found.company_id, found.employee_id)
    request = await repo.lock_access_request(ctx.session, found.company_id, found.id)
    if requester is None or request is None:  # cannot happen inside one company; fail closed
        ctx.not_found()
    if request.status in repo.OPEN_ACCESS_REQUEST_STATUSES and await repo.access_request_is_over(
        ctx.session, request.company_id, request.id
    ):
        await _store_expiries(ctx, request.company_id, requester.id)
        await ctx.session.commit()
        ctx.conflict(REQUEST_EXPIRED)
    return requester, request


async def approve(ctx: ServiceContext, request_id: uuid.UUID) -> AccessRequestView:
    found = await _decision_target(ctx, request_id, "rule_pam_self_approval")
    require_recent_authentication(ctx)  # step-up: a passkey sign-in under 5 minutes old
    requester, request = await _lock_for_decision(ctx, found)
    if request.status != "pending":
        ctx.conflict(NOT_PENDING)
    if requester.status != "active":  # the lifecycle hooks normally closed it already
        ctx.conflict(REQUESTER_NOT_ACTIVE)
    grant = _grant(request)
    if not grant:  # a malformed row (the database refuses one): never approve what would give nothing
        ctx.conflict(DECISION_REFUSED)
    standing = (await repo.roles_of(ctx.session, requester.company_id, [requester.id]))[requester.id]
    if _adds_nothing(grant, standing):  # given permanently meanwhile: approving would add nothing
        ctx.conflict(ALREADY_COVERED)
    await _decide(
        ctx, request, from_status="pending", to_status="approved", decided_by=ctx.tenant.employee_id
    )
    view = await _view_of(ctx, request.company_id, request.id)
    await _audit(
        ctx,
        "privileged_access.approved",
        request.company_id,
        request.id,
        {
            "employee_id": requester.id,
            **_what(request),
            "duration_minutes": request.duration_minutes,
            "expires_at": view.expires_at,
        },
    )
    await ctx.session.commit()
    return view


async def reject(ctx: ServiceContext, request_id: uuid.UUID) -> AccessRequestView:
    found = await _decision_target(ctx, request_id, "rule_pam_self_approval")
    requester, request = await _lock_for_decision(ctx, found)
    if request.status != "pending":
        ctx.conflict(NOT_PENDING)
    await _decide(
        ctx, request, from_status="pending", to_status="rejected", decided_by=ctx.tenant.employee_id
    )
    await _audit(
        ctx,
        "privileged_access.rejected",
        request.company_id,
        request.id,
        {"employee_id": requester.id, **_what(request)},
    )
    view = await _view_of(ctx, request.company_id, request.id)
    await ctx.session.commit()
    return view


async def revoke(ctx: ServiceContext, request_id: uuid.UUID) -> AccessRequestView:
    """End a running grant now. Its permissions are gone from the requester's very next API request; Keycloak
    is not involved (the role never was in a token)."""
    found = await _decision_target(ctx, request_id, "rule_pam_self_revoke")
    requester, request = await _lock_for_decision(ctx, found)
    if request.status != "approved":
        ctx.conflict(NOT_RUNNING)
    await _decide(
        ctx,
        request,
        from_status="approved",
        to_status="revoked",
        closed_by=ctx.tenant.employee_id,
        close_reason=ADMINISTRATOR,
    )
    await _audit(
        ctx,
        "privileged_access.revoked",
        request.company_id,
        request.id,
        {"employee_id": requester.id, **_what(request), "reason": ADMINISTRATOR},
    )
    view = await _view_of(ctx, request.company_id, request.id)
    await ctx.session.commit()
    return view


# --------------------------------------------------------------------------- lifecycle hooks


async def close_for_lifecycle(
    ctx: ServiceContext, company_id: uuid.UUID, employee_id: uuid.UUID | None, *, reason: str
) -> None:
    """Cancel pending requests and end running grants of one employee (or, `employee_id=None`, of the whole
    company), in the CALLER's transaction - so they end exactly when the suspension / offboarding / reset
    commits. The caller holds the employee row lock (or the company lock and every employee's lock). Who
    closed them is the acting employee; a platform administrator suspending a company is recorded as no one.
    """
    await _store_expiries(ctx, company_id, employee_id)
    actor = ctx.principal.actor
    closed_by = actor.id if actor.type is ActorType.EMPLOYEE and reason != COMPANY_SUSPENDED else None
    for request in await repo.lock_open_access_requests(ctx.session, company_id, employee_id):
        pending = request.status == "pending"
        await repo.change_access_request(
            ctx.session,
            company_id,
            request.id,
            from_status=request.status,
            to_status="cancelled" if pending else "revoked",
            closed_by=closed_by,
            close_reason=reason,
        )
        await _audit(
            ctx,
            "privileged_access.cancelled" if pending else "privileged_access.revoked",
            company_id,
            request.id,
            {"employee_id": request.employee_id, **_what(request), "reason": reason},
        )


async def close_after_rollback(
    ctx: ServiceContext, company_id: uuid.UUID, employee_id: uuid.UUID, *, reason: str
) -> None:
    """For a lifecycle change whose transaction was ROLLED BACK after Keycloak had already locked the person
    out (the IT passkey reset whose notice e-mail failed): their temporary roles must not outlive it
    (security requirement 7). Ends them in a transaction of its own - the tenant context is set again (it
    ended with the rollback) and the usual lock order is kept. Best effort: if this fails too, it is logged,
    and the grant still ends at expires_at by the database clock."""
    try:
        await set_user_context(ctx.session, ctx.tenant.subject)
        await set_tenant_context(ctx.session, company_id)
        await repo.lock_company(ctx.session, company_id)
        if await repo.lock_employee(ctx.session, company_id, employee_id) is not None:
            await close_for_lifecycle(ctx, company_id, employee_id, reason=reason)
        await ctx.session.commit()
    except Exception:
        logger.exception(
            "Could not end the temporary roles of employee %s after a rolled-back change", employee_id
        )
        await ctx.session.rollback()


async def record_privileged_read(
    ctx: ServiceContext,
    action: str,
    *,
    target_type: str | None = None,
    target_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Security requirement 2 for READS: when only a temporary role allows what this API request reads (the
    request carries an elevation tag), write one audit event - which names that grant - and commit it.
    Reads under standing roles stay unaudited, exactly as before Phase 6."""
    meta = ctx.meta
    if meta.elevation is None:
        return
    tenant = ctx.tenant
    entry = AuditEntry(
        action,
        Outcome.SUCCESS,
        tenant.actor,
        company_id=tenant.company_id,
        target_type=target_type,
        target_id=target_id,
        details=details or {},
    )
    await record(ctx.session, entry, meta)
    await ctx.session.commit()


# --------------------------------------------------------------------------- E6: privileged activity


async def privileged_activity(
    ctx: ServiceContext, *, access_request_id: uuid.UUID | None, limit: int, offset: int
) -> list[ActivityView]:
    rows = await repo.privileged_activity(
        ctx.session, ctx.tenant.company_id, access_request_id=access_request_id, limit=limit, offset=offset
    )
    views = []
    for row in rows:
        event = row[0]
        details = event.details or {}
        elevation = details.get("elevation") if isinstance(details.get("elevation"), dict) else None
        permission = None
        if elevation is not None:
            request_id, role = elevation.get("access_request_id"), elevation.get("role")
            permission = elevation.get("permission")  # absent from tags written before Phase 7
        else:
            request_id = event.target_id if event.target_type == TARGET else None
            role = details.get("role")
        views.append(
            ActivityView(
                id=event.id,
                occurred_at=event.occurred_at,
                action=event.action,
                outcome=event.outcome,
                reason=event.reason,
                actor_type=event.actor_type,
                actor_id=event.actor_id,
                actor_name=_name(row.actor_first_name, row.actor_last_name),
                target_type=event.target_type,
                target_id=event.target_id,
                access_request_id=_as_uuid(request_id),
                role=role if isinstance(role, str) else None,
                permission=permission if isinstance(permission, str) else None,
                under_temporary_role=elevation is not None,
            )
        )
    return views


def _as_uuid(value: Any) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value)) if value is not None else None
    except ValueError:
        return None
