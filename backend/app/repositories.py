"""Tenant-scoped queries (layer 2 of tenant isolation).

EVERY function takes `company_id` and filters by it explicitly, even though Row-Level Security
(layer 1) would also hide other companies' rows. A test runs these functions on a connection that
BYPASSES RLS and checks they still return only the requested company's data.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, Select, and_, case, func, insert, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.db.models import (
    AuditEvent,
    Company,
    Department,
    Employee,
    EmployeeRole,
    Invitation,
    KnownPasskey,
    PrivilegedAccessRequest,
)
from app.invitations.tokens import INVITATION_LIFETIME

OPEN_INVITATION_STATUSES = ("pending", "redeemed")
# Decision D2: activation within 30 minutes of redemption (the invitation trigger enforces the same limit).
ACTIVATION_WINDOW = timedelta(minutes=30)


async def get_company(session: AsyncSession, company_id: uuid.UUID) -> Company | None:
    return await session.scalar(select(Company).where(Company.id == company_id))


async def lock_company(session: AsyncSession, company_id: uuid.UUID) -> Company | None:
    """SELECT ... FOR UPDATE: a second request for the same company waits here until the first one
    commits or rolls back. Used for actions that must happen at most once (first-admin bootstrap), for every
    change that can remove an ACTIVE company admin (rule R4 counts under this lock - finding R-L1) and for the
    company's own status change (T41). Fresh values (populate_existing).

    LOCK ORDER (ADR-0014): company row -> employee row(s) -> invitation row(s). Every transaction that takes
    more than one of these takes them in this order, so two requests can never wait for each other.

    FOR NO KEY UPDATE, not FOR UPDATE: almost every insert (audit events, invitations, roles...) references
    the company row, and each such foreign-key check takes a KEY SHARE lock on it. FOR UPDATE would block
    those checks, so a request holding an EMPLOYEE lock and writing its audit row would wait for a request
    holding the company lock and waiting for that employee - a deadlock (measured in test_api_hardening).
    NO KEY UPDATE still makes two company lockers run one after the other."""
    return await session.scalar(
        select(Company)
        .where(Company.id == company_id)
        .with_for_update(key_share=True)  # PostgreSQL: FOR NO KEY UPDATE
        .execution_options(populate_existing=True)
    )


async def get_department(
    session: AsyncSession, company_id: uuid.UUID, department_id: uuid.UUID
) -> Department | None:
    return await session.scalar(
        select(Department).where(Department.company_id == company_id, Department.id == department_id)
    )


async def list_departments(session: AsyncSession, company_id: uuid.UUID) -> list[Department]:
    result = await session.scalars(
        select(Department).where(Department.company_id == company_id).order_by(Department.name)
    )
    return list(result)


async def get_employee(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID
) -> Employee | None:
    return await session.scalar(
        select(Employee).where(Employee.company_id == company_id, Employee.id == employee_id)
    )


async def list_employees(
    session: AsyncSession, company_id: uuid.UUID, *, only_active: bool, limit: int, offset: int
) -> list[Employee]:
    query = select(Employee).where(Employee.company_id == company_id)
    if only_active:
        query = query.where(Employee.status == "active")
    result = await session.scalars(
        query.order_by(Employee.last_name, Employee.first_name, Employee.id).limit(limit).offset(offset)
    )
    return list(result)


async def roles_of(
    session: AsyncSession, company_id: uuid.UUID, employee_ids: list[uuid.UUID]
) -> dict[uuid.UUID, set[str]]:
    roles: dict[uuid.UUID, set[str]] = defaultdict(set)
    if employee_ids:
        rows = await session.execute(
            select(EmployeeRole.employee_id, EmployeeRole.role).where(
                EmployeeRole.company_id == company_id, EmployeeRole.employee_id.in_(employee_ids)
            )
        )
        for employee_id, role in rows:
            roles[employee_id].add(role)
    return roles


async def count_active_company_admins(session: AsyncSession, company_id: uuid.UUID) -> int:
    return await session.scalar(
        select(func.count())
        .select_from(EmployeeRole)
        .join(
            Employee,
            (Employee.company_id == EmployeeRole.company_id) & (Employee.id == EmployeeRole.employee_id),
        )
        .where(
            EmployeeRole.company_id == company_id,
            EmployeeRole.role == "company_admin",
            Employee.status == "active",
        )
    )


async def has_any_company_admin(session: AsyncSession, company_id: uuid.UUID) -> bool:
    """True if a non-offboarded employee already holds company_admin (bootstrap is one-time)."""
    count = await session.scalar(
        select(func.count())
        .select_from(EmployeeRole)
        .join(
            Employee,
            (Employee.company_id == EmployeeRole.company_id) & (Employee.id == EmployeeRole.employee_id),
        )
        .where(
            EmployeeRole.company_id == company_id,
            EmployeeRole.role == "company_admin",
            Employee.status != "offboarded",
        )
    )
    return count > 0


# --------------------------------------------------------------------------- invitations


async def get_invitation(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID, invitation_id: uuid.UUID
) -> Invitation | None:
    return await session.scalar(
        select(Invitation).where(
            Invitation.company_id == company_id,
            Invitation.employee_id == employee_id,
            Invitation.id == invitation_id,
        )
    )


async def list_invitations(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID, *, limit: int, offset: int
) -> list[Invitation]:
    result = await session.scalars(
        select(Invitation)
        .where(Invitation.company_id == company_id, Invitation.employee_id == employee_id)
        .order_by(Invitation.created_at.desc(), Invitation.id)
        .limit(limit)
        .offset(offset)
    )
    return list(result)


async def close_open_invitations(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID
) -> list[uuid.UUID]:
    """Revoke the employee's open invitation, so an older link stops working (one UPDATE, atomic)."""
    result = await session.execute(
        update(Invitation)
        .where(
            Invitation.company_id == company_id,
            Invitation.employee_id == employee_id,
            Invitation.status.in_(OPEN_INVITATION_STATUSES),
        )
        .values(status="revoked")
        .returning(Invitation.id)
        .execution_options(synchronize_session=False)
    )
    return list(result.scalars())


async def add_invitation(
    session: AsyncSession,
    *,
    company_id: uuid.UUID,
    employee_id: uuid.UUID,
    token_hash: bytes,
    sent_to_email: str,
    purpose: str,
    created_by_sub: uuid.UUID,
) -> Invitation:
    """Insert ONLY the columns the runtime role may supply. Expiry uses the DATABASE clock, the same
    clock as created_at, so the lifetime is exactly 30 minutes (the table's CHECK caps it there)."""
    return (
        await session.scalars(
            insert(Invitation)
            .values(
                company_id=company_id,
                employee_id=employee_id,
                token_hash=token_hash,
                sent_to_email=sent_to_email,
                purpose=purpose,
                created_by_sub=created_by_sub,
                expires_at=func.now() + INVITATION_LIFETIME,
            )
            .returning(Invitation)
        )
    ).one()


async def revoke_invitation(session: AsyncSession, company_id: uuid.UUID, invitation_id: uuid.UUID) -> bool:
    """Atomic: only an invitation that is STILL open is revoked (False if it changed meanwhile)."""
    result = await session.execute(
        update(Invitation)
        .where(
            Invitation.company_id == company_id,
            Invitation.id == invitation_id,
            Invitation.status.in_(OPEN_INVITATION_STATUSES),
        )
        .values(status="revoked")
        .returning(Invitation.id)
        .execution_options(synchronize_session=False)
    )
    return result.scalar_one_or_none() is not None


# --------------------------------------------------------------------------- redemption (public endpoint)


async def find_invitation_by_hash(
    session: AsyncSession, token_hash: bytes
) -> tuple[uuid.UUID, uuid.UUID] | None:
    """(invitation id, company id) for this digest, or None. The ONE query without a company filter, by
    design: the redeemer's company is unknown. RLS (app.invitation_hash) reveals only the matching row."""
    row = (
        await session.execute(
            select(Invitation.id, Invitation.company_id).where(Invitation.token_hash == token_hash)
        )
    ).one_or_none()
    return (row.id, row.company_id) if row else None


async def get_invitation_by_id(
    session: AsyncSession, company_id: uuid.UUID, invitation_id: uuid.UUID
) -> Invitation | None:
    return await session.scalar(
        select(Invitation).where(Invitation.company_id == company_id, Invitation.id == invitation_id)
    )


async def invitation_has_expired(
    session: AsyncSession, company_id: uuid.UUID, invitation_id: uuid.UUID
) -> bool:
    """Judged by the DATABASE clock - the same clock the single-use UPDATE and the trigger use."""
    return bool(
        await session.scalar(
            select(Invitation.expires_at <= func.now()).where(
                Invitation.company_id == company_id, Invitation.id == invitation_id
            )
        )
    )


async def claim_invitation(session: AsyncSession, company_id: uuid.UUID, invitation_id: uuid.UUID) -> bool:
    """The single-use step (design §3). Locks the row until commit/rollback: a concurrent claim waits here
    and then matches nothing, because the status is no longer 'pending'."""
    result = await session.execute(
        update(Invitation)
        .where(
            Invitation.company_id == company_id,
            Invitation.id == invitation_id,
            Invitation.status == "pending",
            Invitation.expires_at > func.now(),
        )
        .values(status="redeemed")
        .returning(Invitation.id)
        .execution_options(synchronize_session=False)
    )
    return result.scalar_one_or_none() is not None


async def close_invitation(
    session: AsyncSession, company_id: uuid.UUID, invitation_id: uuid.UUID, status: str
) -> bool:
    """Close a still-open invitation as 'expired' or 'revoked' (the trigger writes closed_at)."""
    result = await session.execute(
        update(Invitation)
        .where(
            Invitation.company_id == company_id,
            Invitation.id == invitation_id,
            Invitation.status.in_(OPEN_INVITATION_STATUSES),
        )
        .values(status=status)
        .returning(Invitation.id)
        .execution_options(synchronize_session=False)
    )
    return result.scalar_one_or_none() is not None


# --------------------------------------------------------------------------- activation (step 3.5)


async def lock_employee(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID
) -> Employee | None:
    """Row lock until commit: two activations of one employee run one after the other. Fresh values
    (populate_existing), not what an earlier query of this request loaded."""
    return await session.scalar(
        select(Employee)
        .where(Employee.company_id == company_id, Employee.id == employee_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


async def lock_company_employees(
    session: AsyncSession, company_id: uuid.UUID, *, statuses: tuple[str, ...]
) -> list[Employee]:
    """Lock every employee of the company with one of `statuses`, in id order (a fixed order, so two
    multi-row lockers cannot deadlock). Used by the company status change (T41) after `lock_company`."""
    result = await session.scalars(
        select(Employee)
        .where(Employee.company_id == company_id, Employee.status.in_(statuses))
        .order_by(Employee.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return list(result)


async def lock_redeemed_invitation(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID
) -> Invitation | None:
    """The employee's open invitation if it is 'redeemed' (the database allows at most ONE open one)."""
    return await session.scalar(
        select(Invitation)
        .where(
            Invitation.company_id == company_id,
            Invitation.employee_id == employee_id,
            Invitation.status == "redeemed",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )


async def activation_window_passed(
    session: AsyncSession, company_id: uuid.UUID, invitation_id: uuid.UUID
) -> bool:
    """Judged by the DATABASE clock - the clock that wrote redeemed_at and that the trigger uses."""
    return bool(
        await session.scalar(
            select(Invitation.redeemed_at <= func.now() - ACTIVATION_WINDOW).where(
                Invitation.company_id == company_id, Invitation.id == invitation_id
            )
        )
    )


async def complete_invitation(session: AsyncSession, company_id: uuid.UUID, invitation_id: uuid.UUID) -> bool:
    """redeemed -> completed (the trigger stamps completed_at and enforces the 30-minute window)."""
    result = await session.execute(
        update(Invitation)
        .where(
            Invitation.company_id == company_id,
            Invitation.id == invitation_id,
            Invitation.status == "redeemed",
        )
        .values(status="completed")
        .returning(Invitation.id)
        .execution_options(synchronize_session=False)
    )
    return result.scalar_one_or_none() is not None


async def activate_employee(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID
) -> datetime | None:
    """invited -> active. activated_at is NOT supplied: migration 0005 writes it from the database clock,
    and refuses the change unless this employee's invitation was completed in this same transaction."""
    result = await session.execute(
        update(Employee)
        .where(Employee.company_id == company_id, Employee.id == employee_id, Employee.status == "invited")
        .values(status="active", updated_at=func.now())
        .returning(Employee.activated_at)
        .execution_options(synchronize_session=False)
    )
    return result.scalar_one_or_none()


async def record_known_passkeys(
    session: AsyncSession,
    company_id: uuid.UUID,
    employee_id: uuid.UUID,
    passkeys: list[tuple[str, str | None]],
) -> None:
    """The baseline of (credential id, label) as Keycloak reported it. An id already known is left as is."""
    if not passkeys:
        return
    await session.execute(
        pg_insert(KnownPasskey.__table__)
        .values(
            [
                {"company_id": company_id, "employee_id": employee_id, "credential_id": cid, "label": label}
                for cid, label in passkeys
            ]
        )
        .on_conflict_do_nothing(index_elements=["employee_id", "credential_id"])
    )


# --------------------------------------------------------------------------- passkeys (step 3.7)


async def active_known_passkeys(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID
) -> list[KnownPasskey]:
    """The passkeys AccessHub has recorded for this employee and not yet seen removed."""
    result = await session.scalars(
        select(KnownPasskey)
        .where(
            KnownPasskey.company_id == company_id,
            KnownPasskey.employee_id == employee_id,
            KnownPasskey.removed_at.is_(None),
        )
        .order_by(KnownPasskey.first_seen_at, KnownPasskey.credential_id)
    )
    return list(result)


async def mark_known_passkeys_removed(
    session: AsyncSession,
    company_id: uuid.UUID,
    employee_id: uuid.UUID,
    credential_ids: list[str] | None = None,
) -> list[str]:
    """Stamp `removed_at` (database clock) on the employee's active rows - all of them, or only
    `credential_ids`. Rows are never deleted: the history stays."""
    conditions = [
        KnownPasskey.company_id == company_id,
        KnownPasskey.employee_id == employee_id,
        KnownPasskey.removed_at.is_(None),
    ]
    if credential_ids is not None:
        if not credential_ids:
            return []
        conditions.append(KnownPasskey.credential_id.in_(credential_ids))
    result = await session.execute(
        update(KnownPasskey)
        .where(*conditions)
        .values(removed_at=func.now())
        .returning(KnownPasskey.credential_id)
        .execution_options(synchronize_session=False)
    )
    return list(result.scalars())


# --------------------------------------------------------------------------- privileged access (Phase 6)
#
# Whether a request is still pending, or a grant still running, is ALWAYS judged here in SQL with the
# database's now() - the clock that wrote requested_at / expires_at and that the trigger of migration 0007
# uses. Python never compares these timestamps.

PAR = PrivilegedAccessRequest
OPEN_ACCESS_REQUEST_STATUSES = ("pending", "approved")
# A pending request must be decided within 24 hours (decision Q4); migration 0007's trigger enforces the same.
PENDING_LIFETIME = timedelta(hours=24)


def _pending_is_over() -> ColumnElement[bool]:
    return and_(PAR.status == "pending", PAR.requested_at <= func.now() - PENDING_LIFETIME)


def _grant_is_over() -> ColumnElement[bool]:
    return and_(PAR.status == "approved", PAR.expires_at <= func.now())


def access_request_is_running() -> ColumnElement[bool]:
    """True only for an approved request whose time is not over (database clock)."""
    return and_(PAR.status == "approved", PAR.expires_at > func.now())


def _effective_status() -> ColumnElement[str]:
    """The status as it really is now: a pending request older than 24 hours, or a grant past its expires_at,
    is 'expired' even before something stored that (lazily)."""
    return case((_pending_is_over(), "expired"), (_grant_is_over(), "expired"), else_=PAR.status)


def _seconds_left() -> ColumnElement[int | None]:
    return case(
        (access_request_is_running(), func.ceil(func.extract("epoch", PAR.expires_at - func.now()))),
        else_=None,
    )


def _access_request_view_query(company_id: uuid.UUID) -> Select:
    requester, decider, closer = aliased(Employee), aliased(Employee), aliased(Employee)
    same_company = PAR.company_id
    return (
        select(
            PAR,
            _effective_status().label("effective_status"),
            _seconds_left().label("seconds_left"),
            (PAR.requested_at + PENDING_LIFETIME).label("pending_until"),
            requester.first_name.label("requester_first_name"),
            requester.last_name.label("requester_last_name"),
            requester.email.label("requester_email"),
            decider.first_name.label("decider_first_name"),
            decider.last_name.label("decider_last_name"),
            closer.first_name.label("closer_first_name"),
            closer.last_name.label("closer_last_name"),
        )
        .join(requester, and_(requester.company_id == same_company, requester.id == PAR.employee_id))
        .outerjoin(
            decider, and_(decider.company_id == same_company, decider.id == PAR.decided_by_employee_id)
        )
        .outerjoin(closer, and_(closer.company_id == same_company, closer.id == PAR.closed_by_employee_id))
        .where(PAR.company_id == company_id)
    )


async def access_request_views(
    session: AsyncSession,
    company_id: uuid.UUID,
    *,
    request_id: uuid.UUID | None = None,
    employee_id: uuid.UUID | None = None,
    open_only: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> list:
    """Requests with their effective status, seconds left and the names of requester / decider / closer.
    `open_only`: still-pending requests and running grants (judged by the database clock)."""
    query = _access_request_view_query(company_id)
    if request_id is not None:
        query = query.where(PAR.id == request_id)
    if employee_id is not None:
        query = query.where(PAR.employee_id == employee_id)
    if open_only:
        query = query.where(
            or_(
                and_(PAR.status == "pending", PAR.requested_at > func.now() - PENDING_LIFETIME),
                access_request_is_running(),
            )
        )
    result = await session.execute(
        query.order_by(PAR.requested_at.desc(), PAR.id)
        .limit(limit)
        .offset(offset)
        # Fresh values even for a row this session already loaded (a status change above used a core UPDATE).
        .execution_options(populate_existing=True)
    )
    return list(result)


async def get_access_request(
    session: AsyncSession,
    company_id: uuid.UUID,
    request_id: uuid.UUID,
    *,
    employee_id: uuid.UUID | None = None,
) -> PrivilegedAccessRequest | None:
    query = select(PAR).where(PAR.company_id == company_id, PAR.id == request_id)
    if employee_id is not None:  # "one of MINE": anyone else's id is simply not found
        query = query.where(PAR.employee_id == employee_id)
    return await session.scalar(query)


async def lock_access_request(
    session: AsyncSession, company_id: uuid.UUID, request_id: uuid.UUID
) -> PrivilegedAccessRequest | None:
    """Row lock until commit, fresh values. Lock order (ADR-0014): company -> employee -> this request."""
    return await session.scalar(
        select(PAR)
        .where(PAR.company_id == company_id, PAR.id == request_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


async def access_request_is_over(session: AsyncSession, company_id: uuid.UUID, request_id: uuid.UUID) -> bool:
    """Is this open request's time over (a pending one after 24 hours, a grant after expires_at)?"""
    return bool(
        await session.scalar(
            select(or_(_pending_is_over(), _grant_is_over())).where(
                PAR.company_id == company_id, PAR.id == request_id
            )
        )
    )


async def has_open_access_request(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID
) -> bool:
    return bool(
        await session.scalar(
            select(func.count())
            .select_from(PAR)
            .where(
                PAR.company_id == company_id,
                PAR.employee_id == employee_id,
                PAR.status.in_(OPEN_ACCESS_REQUEST_STATUSES),
            )
        )
    )


async def add_access_request(
    session: AsyncSession,
    *,
    company_id: uuid.UUID,
    employee_id: uuid.UUID,
    role: str | None,
    permissions: list[str] | None = None,
    duration_minutes: int,
    reason: str,
) -> PrivilegedAccessRequest:
    """Insert ONLY what the requester chooses - a role, or (Phase 7) the FINAL permission list; id, status
    'pending' and requested_at come from the database."""
    return (
        await session.scalars(
            insert(PAR)
            .values(
                company_id=company_id,
                employee_id=employee_id,
                role=role,
                permissions=permissions,
                duration_minutes=duration_minutes,
                reason=reason,
            )
            .returning(PAR)
        )
    ).one()


async def change_access_request(
    session: AsyncSession,
    company_id: uuid.UUID,
    request_id: uuid.UUID,
    *,
    from_status: str,
    to_status: str,
    decided_by: uuid.UUID | None = None,
    closed_by: uuid.UUID | None = None,
    close_reason: str | None = None,
) -> bool:
    """One atomic step forward (False if the row is no longer in `from_status`). The trigger checks the step
    against the database clock and writes decided_at / expires_at / closed_at."""
    values: dict[str, object] = {"status": to_status}
    if decided_by is not None:
        values["decided_by_employee_id"] = decided_by
    if closed_by is not None:
        values["closed_by_employee_id"] = closed_by
    if close_reason is not None:
        values["close_reason"] = close_reason
    result = await session.execute(
        update(PAR)
        .where(PAR.company_id == company_id, PAR.id == request_id, PAR.status == from_status)
        .values(**values)
        .returning(PAR.id)
        .execution_options(synchronize_session=False)
    )
    return result.scalar_one_or_none() is not None


async def expire_access_requests(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID | None = None
) -> list[tuple[uuid.UUID, uuid.UUID, str | None, list[str] | None, bool]]:
    """Store 'expired' on open requests whose time is over - of one employee, or of the whole company.
    Returns (request id, employee id, role, permissions, was a running grant) for each."""
    conditions = [PAR.company_id == company_id, or_(_pending_is_over(), _grant_is_over())]
    if employee_id is not None:
        conditions.append(PAR.employee_id == employee_id)
    result = await session.execute(
        update(PAR)
        .where(*conditions)
        .values(status="expired")
        .returning(PAR.id, PAR.employee_id, PAR.role, PAR.permissions, PAR.decided_at.is_not(None))
        .execution_options(synchronize_session=False)
    )
    return [tuple(row) for row in result]


async def lock_open_access_requests(
    session: AsyncSession, company_id: uuid.UUID, employee_id: uuid.UUID | None = None
) -> list[PrivilegedAccessRequest]:
    """Open (pending or approved) requests, locked in id order - call expire_access_requests first, so every
    one of them is still pending in time or still running."""
    conditions = [PAR.company_id == company_id, PAR.status.in_(OPEN_ACCESS_REQUEST_STATUSES)]
    if employee_id is not None:
        conditions.append(PAR.employee_id == employee_id)
    result = await session.scalars(
        select(PAR)
        .where(*conditions)
        .order_by(PAR.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return list(result)


async def privileged_activity(
    session: AsyncSession,
    company_id: uuid.UUID,
    *,
    access_request_id: uuid.UUID | None,
    limit: int,
    offset: int,
) -> list:
    """E6: the company's audit events about privileged access - the request lifecycle
    (`privileged_access.*`) and every event recorded under a temporary role (`details.elevation`) - newest
    first, with the acting employee's name."""
    actor = aliased(Employee)
    tagged = AuditEvent.details.has_key("elevation")
    lifecycle = AuditEvent.action.startswith("privileged_access.", autoescape=True)
    query = (
        select(
            AuditEvent,
            actor.first_name.label("actor_first_name"),
            actor.last_name.label("actor_last_name"),
        )
        .outerjoin(
            actor,
            and_(
                AuditEvent.actor_type == "employee",
                actor.company_id == AuditEvent.company_id,
                actor.id == AuditEvent.actor_id,
            ),
        )
        .where(AuditEvent.company_id == company_id, or_(lifecycle, tagged))
    )
    if access_request_id is not None:
        query = query.where(
            or_(
                and_(
                    AuditEvent.target_type == "privileged_access_request",
                    AuditEvent.target_id == access_request_id,
                ),
                AuditEvent.details[("elevation", "access_request_id")].astext == str(access_request_id),
            )
        )
    result = await session.execute(
        query.order_by(AuditEvent.occurred_at.desc(), AuditEvent.id).limit(limit).offset(offset)
    )
    return list(result)
