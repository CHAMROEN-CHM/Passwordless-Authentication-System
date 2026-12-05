"""Employee lifecycle and role assignment, with business rules R1-R7 (docs/phase-2-design.md, section 5).

Order for every change: load the target THROUGH THE TENANT FILTER -> check rules -> change Keycloak
(with compensation if the database then fails) -> audit in the same transaction -> commit.
Keycloak ids always come from the loaded (tenant-scoped) row, never from the request.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException
from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError

from app import repositories as repo
from app.authz.permissions import Role
from app.db.models import Company, Employee, EmployeeRole
from app.keycloak.admin import KeycloakConflict
from app.services.context import ServiceContext, best_effort

ADMIN = Role.COMPANY_ADMIN.value
UPDATABLE_FIELDS = ("first_name", "last_name", "job_title", "department_id")


async def load_target(ctx: ServiceContext, employee_id: uuid.UUID) -> Employee:
    employee = await repo.get_employee(ctx.session, ctx.tenant.company_id, employee_id)
    if employee is None:
        ctx.not_found()  # unknown, or another company's employee: same answer
    return employee


async def _target_roles(ctx: ServiceContext, employee: Employee) -> set[str]:
    return (await repo.roles_of(ctx.session, employee.company_id, [employee.id]))[employee.id]


async def _protect_admins(ctx: ServiceContext, target: Employee, target_roles: set[str]) -> None:
    """R3: only a company admin may act on a company admin."""
    if ADMIN in target_roles and ADMIN not in ctx.tenant.roles:
        await ctx.violation("rule_r3_company_admin_target", company_id=target.company_id, target_id=target.id)


async def _not_self(ctx: ServiceContext, target: Employee, rule: str) -> None:
    if target.id == ctx.tenant.employee_id:
        await ctx.violation(rule, company_id=target.company_id, target_id=target.id)


async def _keep_one_active_admin(ctx: ServiceContext, target: Employee, target_roles: set[str]) -> None:
    """R4: the company must always keep at least one ACTIVE company admin."""
    if ADMIN in target_roles and target.status == "active":
        if await repo.count_active_company_admins(ctx.session, target.company_id) <= 1:
            ctx.conflict("The last active company administrator cannot lose access")


async def _check_department(
    ctx: ServiceContext, company_id: uuid.UUID, department_id: uuid.UUID | None
) -> None:
    if (
        department_id is not None
        and await repo.get_department(ctx.session, company_id, department_id) is None
    ):
        # Another company's department looks exactly like a missing one.
        raise HTTPException(422, detail="Unknown department")


# --------------------------------------------------------------------------- create


async def create_employee(
    ctx: ServiceContext,
    company: Company,
    *,
    email: str,
    first_name: str,
    last_name: str,
    job_title: str | None,
    department_id: uuid.UUID | None,
    roles: tuple[str, ...] = (),
    before_commit: Callable[[Employee], Awaitable[None]] | None = None,
) -> Employee:
    """Create the employee (status invited) and a DISABLED Keycloak identity in the company's organization.

    `before_commit` runs inside the same transaction, just before the commit (the bootstrap flow sends
    the first admin's invitation there). If it fails, nothing is kept and the Keycloak user is deleted."""
    await _check_department(ctx, company.id, department_id)
    try:
        keycloak_user_id = await ctx.call_keycloak(
            "employee.created",
            lambda: ctx.keycloak.create_user(email=email, first_name=first_name, last_name=last_name),
            company_id=company.id,
            target_type="employee",
            target_id=None,
        )
    except KeycloakConflict:
        ctx.conflict("Email already in use")  # never adopt the existing Keycloak account

    try:
        await ctx.call_keycloak(
            "employee.created",
            lambda: ctx.keycloak.add_organization_member(company.keycloak_org_id, keycloak_user_id),
            company_id=company.id,
            target_type="employee",
            target_id=None,
        )
        employee = Employee(
            company_id=company.id,
            keycloak_user_id=keycloak_user_id,
            email=email,
            first_name=first_name,
            last_name=last_name,
            job_title=job_title,
            department_id=department_id,
            # No status, activated_at or offboarded_at: the database starts every employee as 'invited'
            # (the runtime role may not even insert those columns - migration 0005).
        )
        ctx.session.add(employee)
        await ctx.session.flush()
        details: dict[str, Any] = {"email": email, "department_id": department_id}
        await ctx.audit(
            "employee.created",
            company_id=company.id,
            target_type="employee",
            target_id=employee.id,
            details=details,
        )
        for role in roles:
            ctx.session.add(
                EmployeeRole(
                    company_id=company.id,
                    employee_id=employee.id,
                    role=role,
                    granted_by_sub=ctx.principal.subject,
                )
            )
            await ctx.audit(
                "role.granted",
                company_id=company.id,
                target_type="employee",
                target_id=employee.id,
                details={"role": role},
            )
        if before_commit is not None:
            await before_commit(employee)
        await ctx.session.commit()
    except IntegrityError:
        await ctx.session.rollback()
        await best_effort("delete orphaned Keycloak user", lambda: ctx.keycloak.delete_user(keycloak_user_id))
        ctx.conflict("Email already in use")
    except BaseException:
        await best_effort("delete orphaned Keycloak user", lambda: ctx.keycloak.delete_user(keycloak_user_id))
        raise
    return employee


# --------------------------------------------------------------------------- update


async def update_employee(ctx: ServiceContext, employee_id: uuid.UUID, changes: dict[str, Any]) -> Employee:
    target = await load_target(ctx, employee_id)
    await _protect_admins(ctx, target, await _target_roles(ctx, target))
    if target.status == "offboarded":
        ctx.conflict("Offboarded employees cannot be changed")
    if "department_id" in changes:
        await _check_department(ctx, target.company_id, changes["department_id"])

    changed = {
        f: {"old": getattr(target, f), "new": v}
        for f, v in changes.items()
        if f in UPDATABLE_FIELDS and getattr(target, f) != v
    }
    if not changed:
        return target
    for field, values in changed.items():
        setattr(target, field, values["new"])
    if {"first_name", "last_name"} & changed.keys():
        await ctx.call_keycloak(
            "employee.updated",
            lambda: ctx.keycloak.update_user_names(
                target.keycloak_user_id, first_name=target.first_name, last_name=target.last_name
            ),
            company_id=target.company_id,
            target_type="employee",
            target_id=target.id,
        )
    await ctx.audit(
        "employee.updated",
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
        details={"changed": changed},
    )
    await ctx.session.commit()
    return target


# --------------------------------------------------------------------------- lifecycle


async def suspend_employee(ctx: ServiceContext, employee_id: uuid.UUID) -> Employee:
    target = await load_target(ctx, employee_id)
    roles = await _target_roles(ctx, target)
    await _not_self(ctx, target, "rule_r2_self_suspend")
    await _protect_admins(ctx, target, roles)
    if target.status != "active":
        ctx.conflict("Only active employees can be suspended")
    await _keep_one_active_admin(ctx, target, roles)

    # Security-reducing change: lock the identity first (fail-safe if the commit later fails).
    await ctx.call_keycloak(
        "employee.suspended",
        lambda: ctx.keycloak.set_user_enabled(target.keycloak_user_id, False),
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
    )
    await ctx.call_keycloak(
        "employee.suspended",
        lambda: ctx.keycloak.logout_user(target.keycloak_user_id),
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
    )
    target.status = "suspended"
    await ctx.audit(
        "employee.suspended", company_id=target.company_id, target_type="employee", target_id=target.id
    )
    await ctx.session.commit()
    return target


async def reactivate_employee(ctx: ServiceContext, employee_id: uuid.UUID) -> Employee:
    target = await load_target(ctx, employee_id)
    await _protect_admins(ctx, target, await _target_roles(ctx, target))
    if target.status != "suspended":
        ctx.conflict("Only suspended employees can be reactivated")

    # Security-increasing change: database first, Keycloak last, undo Keycloak if the commit fails.
    target.status = "active"
    await ctx.audit(
        "employee.reactivated", company_id=target.company_id, target_type="employee", target_id=target.id
    )
    await ctx.session.flush()
    await ctx.call_keycloak(
        "employee.reactivated",
        lambda: ctx.keycloak.set_user_enabled(target.keycloak_user_id, True),
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
    )
    try:
        await ctx.session.commit()
    except BaseException:
        await best_effort(
            "re-disable Keycloak user", lambda: ctx.keycloak.set_user_enabled(target.keycloak_user_id, False)
        )
        raise
    return target


async def offboard_employee(ctx: ServiceContext, employee_id: uuid.UUID) -> Employee:
    target = await load_target(ctx, employee_id)
    roles = await _target_roles(ctx, target)
    await _not_self(ctx, target, "rule_r2_self_offboard")
    await _protect_admins(ctx, target, roles)
    if target.status == "offboarded":
        ctx.conflict("Employee is already offboarded")
    await _keep_one_active_admin(ctx, target, roles)

    await ctx.call_keycloak(
        "employee.offboarded",
        lambda: ctx.keycloak.set_user_enabled(target.keycloak_user_id, False),
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
    )
    await ctx.call_keycloak(
        "employee.offboarded",
        lambda: ctx.keycloak.logout_user(target.keycloak_user_id),
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
    )
    for role in sorted(roles):  # R7: every role is revoked, each one audited
        await ctx.audit(
            "role.revoked",
            company_id=target.company_id,
            target_type="employee",
            target_id=target.id,
            details={"role": role, "reason": "offboarded"},
        )
    await ctx.session.execute(
        delete(EmployeeRole).where(
            EmployeeRole.company_id == target.company_id, EmployeeRole.employee_id == target.id
        )
    )
    target.status, target.offboarded_at = "offboarded", datetime.now(UTC)
    await ctx.audit(
        "employee.offboarded", company_id=target.company_id, target_type="employee", target_id=target.id
    )
    await ctx.session.commit()
    return target


# --------------------------------------------------------------------------- roles


async def grant_role(ctx: ServiceContext, employee_id: uuid.UUID, role: Role) -> set[str]:
    target = await load_target(ctx, employee_id)
    await _not_self(ctx, target, "rule_r1_self_role_change")
    roles = await _target_roles(ctx, target)
    if role.value in roles:
        return roles  # idempotent: nothing changed, nothing audited
    if target.status != "active":
        ctx.conflict("Roles can only be granted to active employees")  # R5
    ctx.session.add(
        EmployeeRole(
            company_id=target.company_id,
            employee_id=target.id,
            role=role.value,
            granted_by_sub=ctx.principal.subject,
        )
    )
    await ctx.audit(
        "role.granted",
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
        details={"role": role.value},
    )
    await ctx.session.commit()
    return roles | {role.value}


async def revoke_role(ctx: ServiceContext, employee_id: uuid.UUID, role: Role) -> set[str]:
    target = await load_target(ctx, employee_id)
    await _not_self(ctx, target, "rule_r1_self_role_change")
    roles = await _target_roles(ctx, target)
    if role.value not in roles:
        return roles
    if role is Role.COMPANY_ADMIN:
        await _keep_one_active_admin(ctx, target, roles)
    await ctx.session.execute(
        delete(EmployeeRole).where(
            EmployeeRole.company_id == target.company_id,
            EmployeeRole.employee_id == target.id,
            EmployeeRole.role == role.value,
        )
    )
    await ctx.audit(
        "role.revoked",
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
        details={"role": role.value},
    )
    await ctx.session.commit()
    return roles - {role.value}
