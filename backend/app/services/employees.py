"""Employee lifecycle and role assignment, with business rules R1-R7 (docs/phase-2-design.md, section 5).

Order for every change: load the target THROUGH THE TENANT FILTER -> LOCK it -> check rules on the fresh,
locked values -> change Keycloak (with compensation if the database then fails) -> audit in the same
transaction -> commit. Keycloak ids always come from the loaded (tenant-scoped) row, never from the request.

Serialisation (final review R-M1 / R-L1, ADR-0014): every lifecycle change of an employee holds that
employee's row lock (SELECT ... FOR UPDATE) from before its first Keycloak call until its commit, so two
changes of the same person run one after the other. Without it, a rename (Keycloak: read the whole user,
write it back) could write `enabled=true` back over a suspension running at the same moment. Changes that can
remove an ACTIVE company admin (suspend, offboard, revoking company_admin, the IT passkey reset) and the
reactivation (which must see the company's current status, T41) first lock the COMPANY row. Lock order
everywhere: company -> employee -> invitation.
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
from app.services import privileged_access
from app.services.context import ServiceContext, best_effort

ADMIN = Role.COMPANY_ADMIN.value
HR_APP = Role.HR_APP_USER.value
UPDATABLE_FIELDS = ("first_name", "last_name", "job_title", "department_id")


async def load_target(ctx: ServiceContext, employee_id: uuid.UUID) -> Employee:
    employee = await repo.get_employee(ctx.session, ctx.tenant.company_id, employee_id)
    if employee is None:
        ctx.not_found()  # unknown, or another company's employee: same answer
    return employee


async def lock_target(ctx: ServiceContext, employee_id: uuid.UUID, *, company_first: bool) -> Employee:
    """The target through the tenant filter (404 for unknown or foreign ids, before any lock), then LOCKED
    with fresh values. `company_first`: take the company row lock before the employee's (lock order)."""
    target = await load_target(ctx, employee_id)
    if company_first:
        await repo.lock_company(ctx.session, target.company_id)
    locked = await repo.lock_employee(ctx.session, target.company_id, target.id)
    if locked is None:  # cannot happen inside one company's tenant context; fail closed
        ctx.not_found()
    return locked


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
    """R4: the company must always keep at least one ACTIVE company admin. The caller must hold the COMPANY
    row lock (`lock_target(..., company_first=True)`): two admins removing each other at the same moment
    would otherwise both count two and both succeed (finding R-L1)."""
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
    if HR_APP in roles:
        # Phase 5 (D3): HR access only for ACTIVE employees, and only through grant_role (Keycloak sync).
        raise ValueError("hr_app_user cannot be given at creation; grant it after activation")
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
    # Locked: the Keycloak rename reads the whole user and writes it back, so it must never overlap a
    # suspension / offboarding of the same person (it would write `enabled=true` back - R-M1).
    target = await lock_target(ctx, employee_id, company_first=False)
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
    target = await lock_target(ctx, employee_id, company_first=True)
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
    # Phase 6: pending requests are cancelled and running temporary roles end, in this same transaction.
    await privileged_access.close_for_lifecycle(
        ctx, target.company_id, target.id, reason=privileged_access.EMPLOYEE_SUSPENDED
    )
    target.status = "suspended"
    await ctx.audit(
        "employee.suspended", company_id=target.company_id, target_type="employee", target_id=target.id
    )
    await ctx.session.commit()
    return target


async def reactivate_employee(ctx: ServiceContext, employee_id: uuid.UUID) -> Employee:
    target = await lock_target(ctx, employee_id, company_first=True)
    await _protect_admins(ctx, target, await _target_roles(ctx, target))
    if target.status != "suspended":
        ctx.conflict("Only suspended employees can be reactivated")
    company = await repo.get_company(ctx.session, target.company_id)  # locked above: current status
    if company is None or company.status != "active":
        # T41: never re-enable a Keycloak account while its company is suspended (the company's
        # suspension may have committed while this request waited for the lock).
        ctx.conflict("The company is not active")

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
    target = await lock_target(ctx, employee_id, company_first=True)
    roles = await _target_roles(ctx, target)
    await _not_self(ctx, target, "rule_r2_self_offboard")
    await _protect_admins(ctx, target, roles)
    if target.status == "offboarded":
        ctx.conflict("Employee is already offboarded")
    await _keep_one_active_admin(ctx, target, roles)

    # Security-reducing, Keycloak first. HR access goes first of all: if the HR client cannot be verified,
    # nothing has changed yet (409); suspension still works in that case.
    await remove_hr_app_access(ctx, target, roles, "employee.offboarded")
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
    # Phase 6: pending requests are cancelled and running temporary roles end, in this same transaction.
    await privileged_access.close_for_lifecycle(
        ctx, target.company_id, target.id, reason=privileged_access.EMPLOYEE_OFFBOARDED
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
    # An open (pending or redeemed) invitation must not outlive the person's employment (R-M1): close it,
    # so its link stops working. The employee row lock is held, so a redemption cannot be half-way through.
    for invitation_id in await repo.close_open_invitations(ctx.session, target.company_id, target.id):
        await ctx.audit(
            "invitation.revoked",
            company_id=target.company_id,
            target_type="invitation",
            target_id=invitation_id,
            details={"employee_id": target.id, "reason": "offboarded"},
        )
    target.status, target.offboarded_at = "offboarded", datetime.now(UTC)
    await ctx.audit(
        "employee.offboarded", company_id=target.company_id, target_type="employee", target_id=target.id
    )
    await ctx.session.commit()
    return target


# --------------------------------------------------------------------------- roles


async def grant_role(ctx: ServiceContext, employee_id: uuid.UUID, role: Role) -> set[str]:
    target = await lock_target(ctx, employee_id, company_first=False)  # R5 judged on the current status
    await _not_self(ctx, target, "rule_r1_self_role_change")
    roles = await _target_roles(ctx, target)
    if role is Role.HR_APP_USER:
        return await _grant_hr_app_access(ctx, target, roles)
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
    # Revoking company_admin can remove the last active admin: R4 counts under the company lock (R-L1).
    target = await lock_target(ctx, employee_id, company_first=role is Role.COMPANY_ADMIN)
    await _not_self(ctx, target, "rule_r1_self_role_change")
    roles = await _target_roles(ctx, target)
    if role is Role.HR_APP_USER:
        return await _revoke_hr_app_access(ctx, target, roles)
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


# --------------------------------------------------------------------------- HR application access (Phase 5)
#
# `hr_app_user` lives in TWO places that must agree: the database row (AccessHub's record, shown in the admin
# console) and the Keycloak client role `hr-app:user` (what the HR application checks). Rules (D1-D7):
# * grant (raises access): R5 - active employees only. Database first (row, audit, flush), then Keycloak
#   (verified mapping), then commit; if the commit fails, the mapping is removed again.
# * revoke (lowers access, D6): Keycloak first - remove the role, then end ALL her Keycloak sessions - then
#   the database and the audit, then commit. If anything fails half-way, the role is already gone from
#   Keycloak (fail-safe), the request answers an error and repeating the revoke finishes it.
# * offboarding and the IT passkey reset (D7) remove it too (`remove_hr_app_access`), Keycloak first.


async def _grant_hr_app_access(ctx: ServiceContext, target: Employee, roles: set[str]) -> set[str]:
    held = HR_APP in roles
    if target.status != "active":
        if held:  # kept during a suspension: nothing to change (as for every role)
            return roles
        ctx.conflict("Roles can only be granted to active employees")  # R5 (D3)
    if not held:
        ctx.session.add(
            EmployeeRole(
                company_id=target.company_id,
                employee_id=target.id,
                role=HR_APP,
                granted_by_sub=ctx.principal.subject,
            )
        )
        await ctx.audit(
            "role.granted",
            company_id=target.company_id,
            target_type="employee",
            target_id=target.id,
            details={"role": HR_APP},
        )
        await ctx.session.flush()  # the row is valid before Keycloak is touched

    added = await ctx.call_keycloak(
        "role.granted",
        lambda: ctx.keycloak.add_hr_app_role(target.keycloak_user_id),
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
    )
    if held and not added:
        return roles  # repeated grant: already consistent everywhere, nothing audited
    if held:  # the record said yes but Keycloak said no: the mapping was put back
        await ctx.audit(
            "role.granted",
            company_id=target.company_id,
            target_type="employee",
            target_id=target.id,
            details={"role": HR_APP, "keycloak_resynced": True},
        )
    try:
        await ctx.session.commit()
    except BaseException:
        if added:
            await best_effort(
                "remove the HR role again", lambda: ctx.keycloak.remove_hr_app_role(target.keycloak_user_id)
            )
        raise
    return roles | {HR_APP}


async def _revoke_hr_app_access(ctx: ServiceContext, target: Employee, roles: set[str]) -> set[str]:
    held = HR_APP in roles
    if not held and not ctx.keycloak.hr_app_configured:
        return roles  # nothing recorded, and nothing AccessHub could have mapped here
    removed = await ctx.call_keycloak(
        "role.revoked",
        lambda: ctx.keycloak.remove_hr_app_role(target.keycloak_user_id),
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
    )
    if not held and not removed:
        return roles  # repeated revoke: already gone everywhere
    # D6: end every Keycloak session of hers. The HR application hears it at once (back-channel logout);
    # the portal and any other application of the same session (e.g. Finance) sign her out too.
    await ctx.call_keycloak(
        "role.revoked",
        lambda: ctx.keycloak.logout_user(target.keycloak_user_id),
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
    )
    details: dict[str, Any] = {"role": HR_APP, "signed_out_everywhere": True}
    if held:
        await ctx.session.execute(
            delete(EmployeeRole).where(
                EmployeeRole.company_id == target.company_id,
                EmployeeRole.employee_id == target.id,
                EmployeeRole.role == HR_APP,
            )
        )
    else:  # Keycloak held a mapping the database did not record (e.g. a failed undo): now consistent
        details["keycloak_only"] = True
    await ctx.audit(
        "role.revoked",
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
        details=details,
    )
    await ctx.session.commit()
    return roles - {HR_APP}


async def remove_hr_app_access(ctx: ServiceContext, target: Employee, roles: set[str], action: str) -> None:
    """Offboarding and the IT passkey reset (D7): take `hr-app:user` away in Keycloak, as the FIRST
    security-reducing step (if the HR client cannot be verified, nothing has changed yet: 409). Runs when the
    database records the role, and whenever the HR client is configured (it also clears a mapping the
    database never recorded). The caller deletes the database row and audits it."""
    if HR_APP not in roles and not ctx.keycloak.hr_app_configured:
        return
    await ctx.call_keycloak(
        action,
        lambda: ctx.keycloak.remove_hr_app_role(target.keycloak_user_id),
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
    )


async def drop_hr_app_role_record(ctx: ServiceContext, target: Employee, *, reason: str) -> None:
    """The database half of `remove_hr_app_access` (call it after that, in the same transaction)."""
    await ctx.session.execute(
        delete(EmployeeRole).where(
            EmployeeRole.company_id == target.company_id,
            EmployeeRole.employee_id == target.id,
            EmployeeRole.role == HR_APP,
        )
    )
    await ctx.audit(
        "role.revoked",
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
        details={"role": HR_APP, "reason": reason},
    )
