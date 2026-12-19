"""Platform-level company management (platform administrators only).

Platform admins manage companies; they cannot read any company's employee data. The one exception is
bootstrapping the FIRST company administrator, which is allowed only while the company has none. That
admin's onboarding invitation is created and e-mailed in the same transaction (step 3.2.1), through the
same invitation service HR uses - platform admins still do not hold employee:invite.
"""

from __future__ import annotations

import uuid

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import repositories as repo
from app.authz.permissions import Role
from app.core.config import Settings
from app.db.models import Company, Employee
from app.db.tenant import set_tenant_context
from app.keycloak.admin import KeycloakConflict
from app.mail.mailer import Mailer
from app.services import employees, invitations, privileged_access
from app.services.context import ServiceContext, best_effort


async def create_company(ctx: ServiceContext, *, name: str, slug: str) -> Company:
    if await ctx.session.scalar(select(Company.id).where(Company.slug == slug)) is not None:
        ctx.conflict("Company identifier already in use")
    try:
        org_id = await ctx.call_keycloak(
            "company.created",
            lambda: ctx.keycloak.create_organization(name=name, alias=slug),
            company_id=None,
            target_type="company",
            target_id=None,
        )
    except KeycloakConflict:
        ctx.conflict("Company identifier already in use")

    try:
        company = Company(name=name, slug=slug, keycloak_org_id=org_id)
        ctx.session.add(company)
        await ctx.session.flush()
        # The audit row belongs to the new company's own trail.
        await set_tenant_context(ctx.session, company.id)
        await ctx.audit(
            "company.created",
            company_id=company.id,
            target_type="company",
            target_id=company.id,
            details={"slug": slug},
        )
        await ctx.session.commit()
    except IntegrityError:
        await ctx.session.rollback()
        await best_effort(
            "delete orphaned Keycloak organization", lambda: ctx.keycloak.delete_organization(org_id)
        )
        ctx.conflict("Company identifier already in use")
    except BaseException:
        await best_effort(
            "delete orphaned Keycloak organization", lambda: ctx.keycloak.delete_organization(org_id)
        )
        raise
    return company


async def list_companies(ctx: ServiceContext) -> list[Company]:
    return list(await ctx.session.scalars(select(Company).order_by(Company.name)))


# Employees whose Keycloak account a company suspension disables (offboarded ones are disabled for good).
SUSPENSION_SCOPE = ("invited", "active", "suspended")


async def set_company_status(ctx: ServiceContext, company_id: uuid.UUID, status: str) -> Company:
    """Suspend or reactivate a company - in the database AND in Keycloak (threat T41, ADR-0014).

    The AccessHub API already refuses every user of a suspended company, but the Phase 4 applications trust
    Keycloak alone, so a suspension must reach Keycloak:
    * suspend: lock the company row, then every non-offboarded employee row (id order); for each of them
      disable the Keycloak account and end its sessions - Keycloak FIRST (security-reducing), then the
      status, the audit and the commit. A Keycloak failure stops with 503 and an audited failure; whatever
      already happened only REDUCED access, and sending the same request again completes it (a repeated
      suspension re-applies the Keycloak side, so it is also the repair for a partial failure).
    * reactivate: re-enable ONLY employees whose status is `active`. Invited employees stay disabled (a
      redeemed-but-not-activated invitation has to be sent again); suspended and offboarded ones are not
      touched. Security-INCREASING, so the database change is made first (flushed, not committed), the
      accounts are enabled last, and if anything fails the accounts enabled so far are disabled again
      (best effort) and nothing is committed.
    Reactivating a company that is already active changes nothing (it never re-enables accounts that
    another failed operation left disabled - that would undo a lock-out)."""
    company = await repo.lock_company(ctx.session, company_id)
    if company is None:
        ctx.not_found()
    unchanged = company.status == status
    if unchanged and status == "active":
        return company
    await set_tenant_context(ctx.session, company.id)  # acting inside this one company, explicitly
    if status == "suspended":
        await _suspend_identities(ctx, company)
        # Phase 6: every pending request of the company is cancelled and every running temporary role ends
        # (the employee rows are locked above, company -> employee -> request).
        await privileged_access.close_for_lifecycle(
            ctx, company.id, None, reason=privileged_access.COMPANY_SUSPENDED
        )
    else:
        company.status = status
        await ctx.audit(
            "company.reactivated", company_id=company.id, target_type="company", target_id=company.id
        )
        await ctx.session.flush()
        await _reactivate_identities(ctx, company)
        return company
    if not unchanged:
        company.status = status
    await ctx.audit(
        "company.suspended",
        company_id=company.id,
        target_type="company",
        target_id=company.id,
        details={"repeated": unchanged} if unchanged else None,
    )
    await ctx.session.commit()
    return company


async def _suspend_identities(ctx: ServiceContext, company: Company) -> None:
    people = await repo.lock_company_employees(ctx.session, company.id, statuses=SUSPENSION_SCOPE)
    for person in people:
        user_id, person_id = person.keycloak_user_id, person.id
        for step in (
            lambda user_id=user_id: ctx.keycloak.set_user_enabled(user_id, False),
            lambda user_id=user_id: ctx.keycloak.logout_user(user_id),
        ):
            await ctx.call_keycloak(
                "company.suspended", step, company_id=company.id, target_type="employee", target_id=person_id
            )
        await ctx.audit(
            "employee.identity_locked",
            company_id=company.id,
            target_type="employee",
            target_id=person_id,
            details={"reason": "company_suspended", "status": person.status},
        )


async def _reactivate_identities(ctx: ServiceContext, company: Company) -> None:
    people = await repo.lock_company_employees(ctx.session, company.id, statuses=("active",))
    targets = [(p.keycloak_user_id, p.id) for p in people]  # plain values: a rollback expires ORM rows
    company_pk = company.id
    enabled: list[uuid.UUID] = []

    async def undo() -> None:
        for user_id in enabled:
            await best_effort(
                "re-disable Keycloak user after a failed company reactivation",
                lambda user_id=user_id: ctx.keycloak.set_user_enabled(user_id, False),
            )

    try:
        for user_id, person_id in targets:
            await ctx.call_keycloak(
                "company.reactivated",
                lambda user_id=user_id: ctx.keycloak.set_user_enabled(user_id, True),
                company_id=company_pk,
                target_type="employee",
                target_id=person_id,
            )
            enabled.append(user_id)
            await ctx.audit(
                "employee.identity_unlocked",
                company_id=company_pk,
                target_type="employee",
                target_id=person_id,
                details={"reason": "company_reactivated"},
            )
        await ctx.session.commit()
    except BaseException:
        await undo()
        raise


async def bootstrap_company_admin(
    ctx: ServiceContext,
    company_id: uuid.UUID,
    *,
    email: str,
    first_name: str,
    last_name: str,
    mailer: Mailer,
    settings: Settings,
) -> Employee:
    # Row lock: two simultaneous bootstraps for one company run one after the other, so the
    # "no admin yet" check below cannot be passed twice (the e-mail is sent inside this transaction,
    # which would otherwise widen that window).
    company = await repo.lock_company(ctx.session, company_id)
    if company is None:
        ctx.not_found()
    if company.status != "active":
        raise HTTPException(409, detail="Company is not active")
    await set_tenant_context(ctx.session, company.id)  # acting inside this one company, explicitly
    if await repo.has_any_company_admin(ctx.session, company.id):
        ctx.conflict("This company already has a company administrator")

    async def invite_first_admin(admin: Employee) -> None:
        # Same transaction as the new admin: if the e-mail fails, the admin and the Keycloak user are
        # removed again, so the platform admin can simply retry the bootstrap.
        await invitations.send_onboarding_invitation(ctx, admin, company, mailer=mailer, settings=settings)

    return await employees.create_employee(
        ctx,
        company,
        email=email,
        first_name=first_name,
        last_name=last_name,
        job_title=None,
        department_id=None,
        roles=(Role.COMPANY_ADMIN.value,),
        before_commit=invite_first_admin,
    )
