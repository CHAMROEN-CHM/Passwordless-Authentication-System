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

Removing your own passkey ends your OTHER sessions (final review R-M2, decision: option B, ADR-0014): a lost
or stolen device that still has an open tab must not keep renewing tokens after its passkey is removed, while
the device doing the removal stays signed in. The current session is the access token's `sid`; without one
(not expected from Keycloak) every session ends, the caller's too - fail safe.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import HTTPException, status

from app import repositories as repo
from app.audit.service import AuditEntry, Outcome, record_separately
from app.core.config import Settings
from app.db.models import Employee
from app.keycloak.admin import KeycloakError, KeycloakNotFound, Passkey, PasskeyInventory
from app.mail.mailer import MailDeliveryError, Mailer
from app.mail.templates import passkey_added_email, passkey_removed_email, passkey_reset_notice_email
from app.services import employees, invitations, privileged_access
from app.services.context import ServiceContext

# The step-up check moved to its own module in Phase 6 (approving a privileged access request uses it too);
# these names stay importable from here, unchanged.
from app.services.step_up import (  # noqa: F401
    STEP_UP_CHALLENGE,
    STEP_UP_DETAIL,
    STEP_UP_FUTURE_TOLERANCE,
    STEP_UP_MAX_AGE,
    require_recent_authentication,
)

logger = logging.getLogger(__name__)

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


def _current_session_id(ctx: ServiceContext) -> str | None:
    """The Keycloak session (`sid`) of the access token this request was made with, if it carried one."""
    token = getattr(ctx.request.state, "verified_token", None)
    return token.session_id if token is not None else None


async def _end_other_sessions(ctx: ServiceContext, user_id: uuid.UUID, keep: str | None) -> int | None:
    """End every Keycloak session of `user_id` except `keep` (R-M2). Returns how many ended, or None when
    `keep` is unknown and ALL sessions were ended instead (Keycloak's logout does not report a count)."""
    if keep is None:
        await ctx.keycloak.logout_user(user_id)
        return None
    ended = 0
    for session_id in await ctx.keycloak.list_user_sessions(user_id):
        if session_id == keep:
            continue
        try:
            await ctx.keycloak.delete_session(session_id)
        except KeycloakNotFound:  # ended by itself meanwhile: the goal is reached
            continue
        ended += 1
    return ended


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
    user_id, company_id, employee_pk = me.keycloak_user_id, me.company_id, me.id
    keep = _current_session_id(ctx)

    # 1. End the caller's OTHER sessions first (R-M2). If Keycloak fails here nothing was deleted yet: 503,
    #    and the very same request can simply be sent again.
    ended = await ctx.call_keycloak(
        "credential.removed",
        lambda: _end_other_sessions(ctx, user_id, keep),
        company_id=company_id,
        target_type="employee",
        target_id=employee_pk,
    )

    # 2. Delete the passkey.
    async def delete() -> bool:
        try:
            await ctx.keycloak.delete_credential(user_id, credential_id)
        except KeycloakNotFound:  # removed in the meantime
            return False
        return True

    if not await ctx.call_keycloak(
        "credential.removed", delete, company_id=company_id, target_type="employee", target_id=employee_pk
    ):
        ctx.not_found()

    # 3. Sweep once more: a session the removed device opened between step 1 and step 2 also ends. Best
    #    effort - the passkey is already gone, so it can open no new session; a failure here is audited.
    late: int | None = 0
    try:
        late = await _end_other_sessions(ctx, user_id, keep)
    except KeycloakError as exc:
        logger.warning("Second session sweep after a passkey removal failed: %s", exc)
        await record_separately(
            ctx.request.app.state.session_factory,
            AuditEntry(
                "credential.sessions_ended",
                Outcome.FAILURE,
                ctx.principal.actor,
                company_id=company_id,
                target_type="employee",
                target_id=employee_pk,
                reason="keycloak_unavailable",
            ),
            ctx.meta,
        )
    signed_out = "all" if ended is None or late is None else ended + late

    await repo.mark_known_passkeys_removed(ctx.session, company_id, employee_pk, [credential_id])
    await ctx.audit(
        "credential.removed",
        company_id=company_id,
        target_type="employee",
        target_id=employee_pk,
        details={
            "passkey_id": credential_id,
            "label": chosen.label,
            "reason": "removed_by_owner",
            "other_devices_signed_out": signed_out,  # never "session": redacted
            "requesting_device_kept": keep is not None,
        },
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
    # Company row, then the employee row (lock order, ADR-0014): R4 below counts admins under the company
    # lock (R-L1), and no other change of this person can overlap the reset. Fresh values, fresh roles.
    await repo.lock_company(ctx.session, target.company_id)
    target = await repo.lock_employee(ctx.session, target.company_id, target.id)
    if target is None or target.status not in RESETTABLE_STATUSES:
        ctx.conflict(NOT_RESETTABLE)
    roles = await employees._target_roles(ctx, target)
    await employees._keep_one_active_admin(ctx, target, roles)

    # 1. Keycloak, security-reducing first: take HR application access away (D7; first, so an HR client that
    #    cannot be verified stops the reset before anything changed), lock the account, end every session,
    #    delete every passkey.
    user_id, company_id = target.keycloak_user_id, target.company_id
    await employees.remove_hr_app_access(ctx, target, roles, "credential.reset")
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
    # Phase 6: pending requests are cancelled and running temporary roles end, in this same transaction.
    await privileged_access.close_for_lifecycle(
        ctx, company_id, target.id, reason=privileged_access.PASSKEYS_RESET
    )
    target.status = "invited"
    if employees.HR_APP in roles:
        # D7: HR access must be granted again explicitly after re-activation. Every other role is kept.
        await employees.drop_hr_app_role_record(ctx, target, reason="passkey_reset")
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
        # Phase 6: the rollback also undid the end of the person's temporary roles. Keycloak has locked them
        # out, so those roles must not outlive this either: ended again, in a transaction of their own.
        await privileged_access.close_after_rollback(  # employee_id: `target` is expired by the rollback
            ctx, company_id, employee_id, reason=privileged_access.PASSKEYS_RESET
        )
        await record_separately(ctx.request.app.state.session_factory, failure, ctx.meta)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail=MAIL_UNAVAILABLE) from None
    await ctx.audit(
        "credential.reset_notified", company_id=company_id, target_type="employee", target_id=target.id
    )
    await ctx.session.commit()
    return ResetResult(status="invited", passkeys_removed=len(passkeys), invitation_expires_at=expires_at)
