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
from app.services import employees, invitations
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


async def set_company_status(ctx: ServiceContext, company_id: uuid.UUID, status: str) -> Company:
    company = await repo.get_company(ctx.session, company_id)
    if company is None:
        ctx.not_found()
    if company.status != status:
        company.status = status
        await set_tenant_context(ctx.session, company.id)
        action = "company.suspended" if status == "suspended" else "company.reactivated"
        await ctx.audit(action, company_id=company.id, target_type="company", target_id=company.id)
        await ctx.session.commit()
    return company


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
