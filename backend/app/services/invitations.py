"""Onboarding invitations: create (and send), list, revoke (docs/phase-3-design.md, sections 3 and 9).

Rules:
* The target is loaded THROUGH THE TENANT FILTER: another company's employee is a plain 404.
* Only `invited` employees get an onboarding invitation; R3 applies (only a company admin may act on
  a company admin). The link always goes to the e-mail address on record (D12), never one from the request.
* "Resend" = create: the employee's open invitation is revoked in the same transaction, so at most one
  link works at any time (the database also enforces this with a unique index).
* The raw token exists only in memory until it is in the e-mail. Only SHA-256(token) is stored; the
  token is never logged, audited or returned.
* The e-mail is sent BEFORE the commit. If sending fails, everything rolls back: the previous invitation
  stays valid, no half-made invitation exists, and the failure is audited separately. (If the mail server
  accepts the message and the commit then fails, the e-mailed link points at a hash that was never stored,
  so it simply does not work - it never grants anything.)
* ONE invitation system with two entry points: HR / company admins (`create_invitation`, tenant route,
  R3) and the platform's one-time bootstrap of the first company admin (app/services/companies.py). Both
  use `send_onboarding_invitation`, which never commits: each caller commits, so the invitation succeeds
  or fails together with whatever created it.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status
from sqlalchemy.exc import IntegrityError

from app import repositories as repo
from app.audit.service import AuditEntry, Outcome, record_separately
from app.core.config import Settings
from app.db.models import Company, Employee, Invitation
from app.invitations.tokens import INVITATION_LIFETIME, invitation_url, new_token
from app.mail.mailer import MailDeliveryError, Mailer
from app.mail.templates import invitation_email, passkey_reset_invitation_email
from app.services import employees
from app.services.context import ServiceContext

ONBOARDING = "onboarding"
PASSKEY_RESET = "passkey_reset"  # step 3.7: the IT reset re-invites through this same system
MAIL_UNAVAILABLE = "E-mail service unavailable, please try again"
# The activation must follow within 30 minutes of redemption (trigger invitations_status_rules).
ACTIVATION_WINDOW = timedelta(minutes=30)


async def _load_target_and_check_r3(ctx: ServiceContext, employee_id: uuid.UUID):
    # Locked (ADR-0014): an invitation change never overlaps an offboarding / redemption of the same person.
    target = await employees.lock_target(ctx, employee_id, company_first=False)
    # Same package: reuse the exact R3 rule of the employee service rather than a copy of it.
    await employees._protect_admins(ctx, target, await employees._target_roles(ctx, target))
    return target


async def create_invitation(
    ctx: ServiceContext, employee_id: uuid.UUID, *, mailer: Mailer, settings: Settings
) -> Invitation:
    """HR / company admin entry point (route needs employee:invite)."""
    target = await _load_target_and_check_r3(ctx, employee_id)
    company = await repo.get_company(ctx.session, target.company_id)
    invitation = await send_onboarding_invitation(ctx, target, company, mailer=mailer, settings=settings)
    await ctx.session.commit()
    return invitation


async def send_onboarding_invitation(
    ctx: ServiceContext,
    target: Employee,
    company: Company,
    *,
    mailer: Mailer,
    settings: Settings,
    purpose: str = ONBOARDING,
) -> Invitation:
    """Revoke the open invitation, store a new one (hash only), audit, and e-mail the link to the address
    on record. Does NOT commit - the caller does. The caller must already have loaded `target` inside
    `company` with that company's tenant context set. On a mail failure: rolls back, audits the failure
    separately, raises 503."""
    if target.status != "invited":
        ctx.conflict("Only invited employees can receive an onboarding invitation")

    token = new_token()
    replaced = await repo.close_open_invitations(ctx.session, target.company_id, target.id)
    try:
        invitation = await repo.add_invitation(
            ctx.session,
            company_id=target.company_id,
            employee_id=target.id,
            token_hash=token.sha256,
            sent_to_email=target.email,  # the address on record, never one from the request
            purpose=purpose,
            created_by_sub=ctx.principal.subject,
        )
    except IntegrityError:  # a concurrent request created one first (unique index): send nothing
        await ctx.session.rollback()
        ctx.conflict("Another invitation was just created for this employee")

    for old_id in replaced:
        await ctx.audit(
            "invitation.revoked",
            company_id=target.company_id,
            target_type="invitation",
            target_id=old_id,
            details={"employee_id": target.id, "reason": "replaced", "replaced_by": invitation.id},
        )
    await ctx.audit(
        "invitation.created",
        company_id=target.company_id,
        target_type="invitation",
        target_id=invitation.id,
        details={
            "employee_id": target.id,
            "purpose": purpose,
            "sent_to_email": target.email,
            "expires_at": invitation.expires_at,
        },
    )

    compose = passkey_reset_invitation_email if purpose == PASSKEY_RESET else invitation_email
    message = compose(
        sender=settings.mail_from,
        recipient=target.email,
        first_name=target.first_name,
        company_name=company.name,
        link=invitation_url(settings.portal_url, token),
        lifetime_minutes=int(INVITATION_LIFETIME.total_seconds() // 60),
    )
    # Read before any rollback: a rollback expires every loaded row, and touching an expired row would
    # trigger a hidden (synchronous) reload, which the async session forbids.
    failure = AuditEntry(
        "invitation.sent",
        Outcome.FAILURE,
        ctx.principal.actor,
        company_id=target.company_id,
        target_type="employee",
        target_id=target.id,
        reason="mail_unavailable",
    )
    try:
        await mailer.send(message)
    except MailDeliveryError:
        await ctx.session.rollback()  # nothing of this request is kept; the previous link still works
        await record_separately(ctx.request.app.state.session_factory, failure, ctx.meta)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail=MAIL_UNAVAILABLE) from None

    await ctx.audit(
        "invitation.sent",
        company_id=target.company_id,
        target_type="invitation",
        target_id=invitation.id,
        details={"employee_id": target.id},
    )
    return invitation  # not committed: the caller commits


async def list_invitations(
    ctx: ServiceContext, employee_id: uuid.UUID, *, limit: int, offset: int
) -> list[Invitation]:
    target = await employees.load_target(ctx, employee_id)
    return await repo.list_invitations(ctx.session, target.company_id, target.id, limit=limit, offset=offset)


async def revoke_invitation(
    ctx: ServiceContext, employee_id: uuid.UUID, invitation_id: uuid.UUID
) -> Invitation:
    target = await _load_target_and_check_r3(ctx, employee_id)
    invitation = await repo.get_invitation(ctx.session, target.company_id, target.id, invitation_id)
    if invitation is None:
        ctx.not_found()  # unknown, another employee's, or another company's: same answer
    if invitation.status == "revoked":
        return invitation  # idempotent: nothing changed, nothing audited (like revoking a role)
    if invitation.status not in repo.OPEN_INVITATION_STATUSES:
        ctx.conflict("Only an open invitation can be revoked")
    account_locked = False
    if invitation.status == "redeemed" and target.status == "invited":
        # R-L2: redemption ENABLED the Keycloak account (the person may already hold a passkey and a
        # session). Revoking must take that back - security-reducing changes first (D9): disable, end
        # sessions, then the database. A Keycloak failure -> 503, nothing changed in the database.
        user_id, company_id, employee_pk = target.keycloak_user_id, target.company_id, target.id
        for step in (
            lambda: ctx.keycloak.set_user_enabled(user_id, False),
            lambda: ctx.keycloak.logout_user(user_id),
        ):
            await ctx.call_keycloak(
                "invitation.revoked",
                step,
                company_id=company_id,
                target_type="employee",
                target_id=employee_pk,
            )
        account_locked = True
    if not await repo.revoke_invitation(ctx.session, target.company_id, invitation.id):
        await ctx.session.rollback()
        ctx.conflict("The invitation changed meanwhile; reload and try again")
    await ctx.session.refresh(invitation)  # status and closed_at as written by the database
    await ctx.audit(
        "invitation.revoked",
        company_id=target.company_id,
        target_type="invitation",
        target_id=invitation.id,
        details={
            "employee_id": target.id,
            "reason": "revoked_by_user",
            "keycloak_account_disabled": account_locked,
        },
    )
    await ctx.session.commit()
    return invitation


def effective_status(invitation: Invitation, now: datetime | None = None) -> str:
    """What the invitation can still do. A 'pending' invitation past its expiry, or a 'redeemed' one past
    the activation window, can no longer be used (the database refuses it) and is reported as expired."""
    now = now or datetime.now(UTC)
    if invitation.status == "pending" and invitation.expires_at <= now:
        return "expired"
    if (
        invitation.status == "redeemed"
        and invitation.redeemed_at is not None
        and invitation.redeemed_at <= now - ACTIVATION_WINDOW
    ):
        return "expired"
    return invitation.status
