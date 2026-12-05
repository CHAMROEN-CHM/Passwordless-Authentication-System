"""Passkey management (step 3.7, docs/phase-3-design.md sections 8, 8b and 13).

Keycloak OWNS every passkey: it runs the WebAuthn ceremonies and keeps the public keys; private keys never
leave the person's device. AccessHub only (a) reads PUBLIC metadata (id, label, created date) live from
Keycloak, (b) asks Keycloak to delete a credential or end sessions, and (c) records public ids in
`known_passkeys` to notice changes.

Whose passkeys:
* Self-service (`/me/passkeys`) always acts on the CALLER's own Keycloak user id, read from the caller's own
  tenant-scoped employee row - never from the request. A credential id only chooses which of the caller's OWN
  passkeys; any other id is a plain 404.
* The IT reset (`/employees/{id}/passkeys/reset`) loads the target through the tenant filter (another
  company's id is a 404), then applies R2 (not yourself), R3 (only a company admin may reset a company admin)
  and R4 (the company
  keeps an active company admin).

Step-up (RFC 9470): removing a passkey and resetting someone's passkeys need a sign-in less than 5 minutes
old (the access token's `auth_time`, K17). Otherwise 401 with
`WWW-Authenticate: Bearer error="insufficient_user_authentication",
max_age=300`, and the portal signs in again with max_age.

Order of changes (D9): security-REDUCING Keycloak changes first (disable, end sessions, delete credentials),
then the database. If Keycloak fails midway, the person is left with FEWER rights, never more, and the
failure is audited.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status

from app import repositories as repo
from app.audit.service import AuditEntry, Outcome, record_separately
from app.core.config import Settings
from app.db.models import Employee
from app.keycloak.admin import KeycloakNotFound, Passkey, PasskeyInventory
from app.mail.mailer import MailDeliveryError, Mailer
from app.mail.templates import passkey_added_email, passkey_removed_email, passkey_reset_notice_email
from app.services import employees, invitations
from app.services.context import ServiceContext

logger = logging.getLogger(__name__)

STEP_UP_MAX_AGE = timedelta(seconds=300)
STEP_UP_FUTURE_TOLERANCE = timedelta(seconds=30)  # the token validator's clock-skew leeway
STEP_UP_DETAIL = "A recent sign-in is required"
STEP_UP_CHALLENGE = (
    'Bearer error="insufficient_user_authentication", '
    'error_description="A recent sign-in is required", max_age=300'
)
LAST_PASSKEY = "You cannot remove your only passkey"
NOT_RESETTABLE = "Only active or invited employees can have their passkeys reset"
MAIL_UNAVAILABLE = invitations.MAIL_UNAVAILABLE
LABEL_LIMIT = 100  # known_passkeys.label CHECK
RESETTABLE_STATUSES = frozenset({"active", "invited"})


@dataclass(frozen=True)
class SyncResult:
    passkeys: list[Passkey]
    added: int
    removed: int


@dataclass(frozen=True)
class ResetResult:
    status: str
    passkeys_removed: int
    invitation_expires_at: datetime


# --------------------------------------------------------------------------- shared helpers


def require_recent_authentication(ctx: ServiceContext) -> None:
    """RFC 9470 step-up: the caller's last REAL sign-in (`auth_time`) must be under 5 minutes old."""
    token = getattr(ctx.request.state, "verified_token", None)
    auth_time = token.auth_time if token is not None else None
    now = datetime.now(UTC)
    if auth_time is None or now - auth_time > STEP_UP_MAX_AGE or auth_time - now > STEP_UP_FUTURE_TOLERANCE:
        logger.info("Step-up required: the caller's sign-in is not recent enough")
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            detail=STEP_UP_DETAIL,
            headers={"WWW-Authenticate": STEP_UP_CHALLENGE},
        )


def _ordered(passkeys: tuple[Passkey, ...] | list[Passkey]) -> list[Passkey]:
    oldest_first = datetime.max.replace(tzinfo=UTC)
    return sorted(passkeys, key=lambda p: (p.created_at or oldest_first, p.id))


async def _inventory(ctx: ServiceContext, employee: Employee, action: str) -> PasskeyInventory:
    """Keycloak's live answer for THIS employee's account (a missing account simply has no passkeys)."""

    async def read() -> PasskeyInventory:
        try:
            return await ctx.keycloak.passkey_inventory(employee.keycloak_user_id)
        except KeycloakNotFound:
            return PasskeyInventory(passkeys=(), other_credential_types=())

    return await ctx.call_keycloak(
        action, read, company_id=employee.company_id, target_type="employee", target_id=employee.id
    )


async def _own_row(ctx: ServiceContext, *, lock: bool) -> Employee:
    """The caller's OWN employee row, through the tenant filter (the principal already proved it is
    active)."""
    tenant = ctx.tenant
    load = repo.lock_employee if lock else repo.get_employee
    me = await load(ctx.session, tenant.company_id, tenant.employee_id)
    if me is None:  # cannot happen for a valid principal; fail closed
        ctx.not_found()
    return me


async def _notify_after_commit(ctx: ServiceContext, mailer: Mailer, message, *, failure: AuditEntry) -> None:
    """For changes that already happened in Keycloak: a failed notification is audited, never hidden."""
    try:
        await mailer.send(message)
    except MailDeliveryError:
        await record_separately(ctx.request.app.state.session_factory, failure, ctx.meta)


# --------------------------------------------------------------------------- self-service (section 8b)


async def list_my_passkeys(ctx: ServiceContext) -> list[Passkey]:
    me = await _own_row(ctx, lock=False)
    return _ordered((await _inventory(ctx, me, "credential.listed")).passkeys)


async def sync_my_passkeys(ctx: ServiceContext, *, mailer: Mailer, settings: Settings) -> SyncResult:
    """Compare Keycloak's list with `known_passkeys`. New passkeys are recorded only AFTER the owner was
    notified (a failed e-mail rolls everything back, so the next sync tries again); vanished ones are marked
    removed."""
    me = await _own_row(ctx, lock=True)  # one sync / removal of this person at a time
    live = _ordered((await _inventory(ctx, me, "credential.synced")).passkeys)
    known = {row.credential_id for row in await repo.active_known_passkeys(ctx.session, me.company_id, me.id)}
    live_ids = {p.id for p in live}
    added = [p for p in live if p.id not in known]
    vanished = sorted(known - live_ids)

    if added:
        await repo.record_known_passkeys(
            ctx.session,
            me.company_id,
            me.id,
            [(p.id, p.label[:LABEL_LIMIT] if p.label else None) for p in added],
        )
        for passkey in added:
            await ctx.audit(
                "credential.added",
                company_id=me.company_id,
                target_type="employee",
                target_id=me.id,
                details={"passkey_id": passkey.id, "label": passkey.label},
            )
    removed = await repo.mark_known_passkeys_removed(ctx.session, me.company_id, me.id, vanished)
    for credential_id in removed:
        await ctx.audit(
            "credential.removed",
            company_id=me.company_id,
            target_type="employee",
            target_id=me.id,
            details={"passkey_id": credential_id, "reason": "not_in_keycloak"},
        )

    if added:
        company = await repo.get_company(ctx.session, me.company_id)
        message = passkey_added_email(
            sender=settings.mail_from,
            recipient=me.email,  # the address on record
            first_name=me.first_name,
            company_name=company.name,
            labels=[p.label for p in added],
            when=datetime.now(UTC),
        )
        failure = AuditEntry(
            "credential.added",
            Outcome.FAILURE,
            ctx.principal.actor,
            company_id=me.company_id,
            target_type="employee",
            target_id=me.id,
            reason="mail_unavailable",
        )
        try:
            await mailer.send(message)
        except MailDeliveryError:
            await ctx.session.rollback()  # not recorded: the next sync notices (and notifies) it again
            await record_separately(ctx.request.app.state.session_factory, failure, ctx.meta)
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail=MAIL_UNAVAILABLE) from None

    await ctx.session.commit()
    return SyncResult(passkeys=live, added=len(added), removed=len(removed))


async def remove_my_passkey(
    ctx: ServiceContext, credential_id: str, *, mailer: Mailer, settings: Settings
) -> None:
    require_recent_authentication(ctx)
    me = await _own_row(ctx, lock=True)  # serialises removals: two at once can never take the last passkey
    live = (await _inventory(ctx, me, "credential.removed")).passkeys
    chosen = next((p for p in live if p.id == credential_id), None)
    if chosen is None:
        ctx.not_found()  # not one of YOUR passkeys (or already gone): the same answer for every other id
    if len(live) <= 1:
        ctx.conflict(LAST_PASSKEY)

    async def delete() -> bool:
        try:
            await ctx.keycloak.delete_credential(me.keycloak_user_id, credential_id)
        except KeycloakNotFound:  # removed in the meantime
            return False
        return True

    if not await ctx.call_keycloak(
        "credential.removed", delete, company_id=me.company_id, target_type="employee", target_id=me.id
    ):
        ctx.not_found()
    await repo.mark_known_passkeys_removed(ctx.session, me.company_id, me.id, [credential_id])
    await ctx.audit(
        "credential.removed",
        company_id=me.company_id,
        target_type="employee",
        target_id=me.id,
        details={"passkey_id": credential_id, "label": chosen.label, "reason": "removed_by_owner"},
    )
    company = await repo.get_company(ctx.session, me.company_id)
    message = passkey_removed_email(
        sender=settings.mail_from,
        recipient=me.email,
        first_name=me.first_name,
        company_name=company.name,
        labels=[chosen.label],
        when=datetime.now(UTC),
    )
    failure = AuditEntry(
        "credential.removed_notified",
        Outcome.FAILURE,
        ctx.principal.actor,
        company_id=me.company_id,
        target_type="employee",
        target_id=me.id,
        reason="mail_unavailable",
    )
    await ctx.session.commit()  # Keycloak already deleted it: the record must stay, even if the e-mail fails
    await _notify_after_commit(ctx, mailer, message, failure=failure)


# --------------------------------------------------------------------------- IT (section 8)


async def list_employee_passkeys(ctx: ServiceContext, employee_id: uuid.UUID) -> list[Passkey]:
    target = await employees.load_target(ctx, employee_id)  # another company's id: 404
    return _ordered((await _inventory(ctx, target, "credential.listed")).passkeys)


async def reset_employee_passkeys(
    ctx: ServiceContext,
    employee_id: uuid.UUID,
    *,
    reason: str,
    verification_method: str,
    ticket_reference: str,
    mailer: Mailer,
    settings: Settings,
) -> ResetResult:
    target = await employees.load_target(ctx, employee_id)  # another company's id: 404
    roles = await employees._target_roles(ctx, target)
    await employees._not_self(ctx, target, "rule_r2_self_passkey_reset")
    await employees._protect_admins(ctx, target, roles)
    require_recent_authentication(ctx)
    target = await repo.lock_employee(
        ctx.session, target.company_id, target.id
    )  # fresh values, one at a time
    if target is None or target.status not in RESETTABLE_STATUSES:
        ctx.conflict(NOT_RESETTABLE)
    await employees._keep_one_active_admin(ctx, target, roles)

    # 1. Keycloak, security-reducing first: lock the account, end every session, delete every passkey.
    user_id, company_id = target.keycloak_user_id, target.company_id
    for step in (
        lambda: ctx.keycloak.set_user_enabled(user_id, False),
        lambda: ctx.keycloak.logout_user(user_id),
    ):
        await ctx.call_keycloak(
            "credential.reset", step, company_id=company_id, target_type="employee", target_id=target.id
        )
    passkeys = (await _inventory(ctx, target, "credential.reset")).passkeys
    for passkey in passkeys:

        async def delete(credential_id: str = passkey.id) -> None:
            try:
                await ctx.keycloak.delete_credential(user_id, credential_id)
            except KeycloakNotFound:  # already gone: the goal is reached
                pass

        await ctx.call_keycloak(
            "credential.reset", delete, company_id=company_id, target_type="employee", target_id=target.id
        )

    # 2. The database: back to `invited`, old passkeys closed, a new passkey_reset invitation to the address
    #    on record.
    previous_status = target.status
    target.status = "invited"
    closed = await repo.mark_known_passkeys_removed(ctx.session, company_id, target.id)
    company = await repo.get_company(ctx.session, company_id)
    actor = await repo.get_employee(ctx.session, company_id, ctx.tenant.employee_id)
    await ctx.session.flush()
    invitation = await invitations.send_onboarding_invitation(
        ctx, target, company, mailer=mailer, settings=settings, purpose=invitations.PASSKEY_RESET
    )
    await ctx.audit(
        "credential.reset",
        company_id=company_id,
        target_type="employee",
        target_id=target.id,
        details={
            "reason": reason,
            "verification_method": verification_method,
            "ticket_reference": ticket_reference,
            "previous_status": previous_status,
            "passkeys_deleted": len(passkeys),
            "known_passkeys_closed": len(closed),
            "invitation_id": invitation.id,
        },
    )

    # 3. Tell the person, separately from the new link: who, when, which ticket.
    notice = passkey_reset_notice_email(
        sender=settings.mail_from,
        recipient=target.email,
        first_name=target.first_name,
        company_name=company.name,
        actor_name=f"{actor.first_name} {actor.last_name}" if actor is not None else "your IT team",
        when=datetime.now(UTC),
        ticket_reference=ticket_reference,
    )
    failure = AuditEntry(
        "credential.reset_notified",
        Outcome.FAILURE,
        ctx.principal.actor,
        company_id=company_id,
        target_type="employee",
        target_id=target.id,
        reason="mail_unavailable",
    )
    expires_at = invitation.expires_at
    try:
        await mailer.send(notice)
    except MailDeliveryError:
        # The database part is undone (the e-mailed link points at a hash that was never stored);
        # Keycloak keeps the account locked without passkeys - fewer rights, never more. IT can simply
        # run the reset again.
        await ctx.session.rollback()
        await record_separately(ctx.request.app.state.session_factory, failure, ctx.meta)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail=MAIL_UNAVAILABLE) from None
    await ctx.audit(
        "credential.reset_notified", company_id=company_id, target_type="employee", target_id=target.id
    )
    await ctx.session.commit()
    return ResetResult(status="invited", passkeys_removed=len(passkeys), invitation_expires_at=expires_at)
