"""Tenant-scoped queries (layer 2 of tenant isolation).

EVERY function takes `company_id` and filters by it explicitly, even though Row-Level Security
(layer 1) would also hide other companies' rows. A test runs these functions on a connection that
BYPASSES RLS and checks they still return only the requested company's data.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Company, Department, Employee, EmployeeRole, Invitation, KnownPasskey
from app.invitations.tokens import INVITATION_LIFETIME

OPEN_INVITATION_STATUSES = ("pending", "redeemed")
# Decision D2: activation within 30 minutes of redemption (the invitation trigger enforces the same limit).
ACTIVATION_WINDOW = timedelta(minutes=30)


async def get_company(session: AsyncSession, company_id: uuid.UUID) -> Company | None:
    return await session.scalar(select(Company).where(Company.id == company_id))


async def lock_company(session: AsyncSession, company_id: uuid.UUID) -> Company | None:
    """SELECT ... FOR UPDATE: a second request for the same company waits here until the first one
    commits or rolls back. Used for actions that must happen at most once (first-admin bootstrap)."""
    return await session.scalar(select(Company).where(Company.id == company_id).with_for_update())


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
