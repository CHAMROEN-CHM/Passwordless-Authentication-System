"""Public invitation redemption and hand-over to Keycloak (docs/phase-3-design.md §1, §3, §9; step 3.3).

The requester is NOT logged in: they only hold the token from the e-mail. Everything they could learn is
one of: "it worked, check your e-mail" / "it worked, sign in" / the generic 410 / try again later (503,
only after a valid token) / 429 from the rate limiter. The specific reason is recorded in the audit log.

Order of work - ONE database transaction, the commit comes last:
1. Find the invitation by SHA-256(token) only (RLS shows that one row), then set the tenant context
   from the row, LOCK the employee row (fresh values) and only then read the invitation's current state and
   the company through the tenant filter. The employee lock serialises the redemption with every lifecycle
   change of that person (offboarding, suspension, IT reset, invitation revoke, company suspension): without
   it, an offboarding could finish while this request was half-way, and step 5 would then ENABLE the account
   of someone already offboarded (final review R-M1, ADR-0014). Lock order: employee, then the invitation
   (step 3's claim) - the same order every other path uses.
2. Refuse (generic 410) unless: status pending, not expired (database clock), employee `invited`,
   company active, invitation bound to the employee's current e-mail. Expired and inconsistent
   invitations are CLOSED (fail closed); used ones are only audited.
3. CLAIM: the single-use UPDATE pending -> redeemed. It locks the row, so a concurrent redemption waits
   and then fails (410). Nothing is committed yet.
4. Verify the Keycloak identity read-only: the user id comes from the tenant-scoped employee row; the
   user must exist, have the employee's e-mail, belong to the company's Keycloak organization and own no
   credential other than a passkey. A mismatch closes the invitation (revoked) -> 410.
5. Change Keycloak: enable, mark the e-mail verified, require passkey registration, and (unless a passkey
   already exists) let Keycloak e-mail a 10-minute set-up link. Then audit and COMMIT.
6. If step 5 or the commit fails: restore the user's exact previous Keycloak state (only this user), roll
   back (the invitation stays pending, so the SAME link can be retried until it expires), audit the
   failure separately, answer 503. A link Keycloak already sent stops working once the user is disabled
   again (verified on Keycloak 26.8.1).

The employee is NOT activated here: activation (step 3.5) needs a real passkey login and a live check.
"""

from __future__ import annotations

import logging
import re
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Literal

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import repositories as repo
from app.audit.service import Actor, ActorType, AuditEntry, Outcome, RequestMeta, record, record_separately
from app.core.config import Settings
from app.db.models import Company, Employee, Invitation
from app.db.tenant import set_invitation_lookup_context, set_tenant_context
from app.invitations.tokens import hash_token
from app.keycloak.admin import (
    PASSKEY_CREDENTIAL_TYPE,
    PASSKEY_SETUP_ACTION,
    KeycloakAdmin,
    KeycloakError,
    KeycloakNotFound,
    KeycloakUser,
)

logger = logging.getLogger(__name__)

GONE = "This invitation link is no longer valid."
TRY_LATER = "Please try again in a few minutes."
SETUP_LINK_LIFESPAN = timedelta(minutes=10)  # decision D2 (Keycloak's own default for admin links is 12 h)
TOKEN_FORMAT = re.compile(r"^[A-Za-z0-9_-]{43}$")  # what secrets.token_urlsafe(32) produces
PUBLIC = Actor(ActorType.UNKNOWN)  # not logged in: whoever holds the link


class InvitationGone(Exception):
    """Answered with the one generic 410, whatever the reason (the reason goes to the audit log)."""


class TryLater(Exception):
    """A temporary failure after a VALID token; nothing was kept, the same link can be used again."""


@dataclass(frozen=True)
class Redeemed:
    next_step: Literal["check_email", "sign_in"]


async def redeem(
    session: AsyncSession,
    *,
    token: str,
    keycloak: KeycloakAdmin,
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
    meta: RequestMeta,
) -> Redeemed:
    if not TOKEN_FORMAT.fullmatch(token):
        await _refuse(session, meta, None, None, "invitation.redemption_failed", "malformed_token")
    digest = hash_token(token)
    await set_invitation_lookup_context(session, digest)
    found = await repo.find_invitation_by_hash(session, digest)
    if found is None:
        await _refuse(session, meta, None, None, "invitation.redemption_failed", "unknown_token")
    invitation_id, company_id = found
    await set_tenant_context(session, company_id)

    invitation = await repo.get_invitation_by_id(session, company_id, invitation_id)
    employee = await repo.lock_employee(session, company_id, invitation.employee_id)  # waits for any change
    await session.refresh(invitation)  # its state as committed by whoever held the lock before us
    company = await repo.get_company(session, company_id)
    if company is not None:
        await session.refresh(company)  # current status (a company suspension may just have committed)
    if invitation.status != "pending":
        await _refuse(
            session,
            meta,
            company_id,
            invitation,
            "invitation.replay_rejected",
            f"already_{invitation.status}",
        )
    if await repo.invitation_has_expired(session, company_id, invitation_id):
        await repo.close_invitation(session, company_id, invitation_id, "expired")
        await _refuse(session, meta, company_id, invitation, "invitation.expired", "expired")
    problem = _binding_problem(invitation, employee, company)
    if problem:
        await repo.close_invitation(session, company_id, invitation_id, "revoked")
        await _refuse(
            session, meta, company_id, invitation, "invitation.redemption_failed", problem, closed=True
        )
    if not await repo.claim_invitation(session, company_id, invitation_id):
        await _refuse(
            session, meta, company_id, invitation, "invitation.replay_rejected", "concurrent_redemption"
        )

    return await _hand_over(
        session,
        invitation=invitation,
        employee=employee,
        company=company,
        keycloak=keycloak,
        settings=settings,
        session_factory=session_factory,
        meta=meta,
    )


def _binding_problem(
    invitation: Invitation, employee: Employee | None, company: Company | None
) -> str | None:
    if employee is None:
        return "employee_missing"
    if employee.status != "invited":
        return "employee_not_invited"
    if company is None or company.status != "active":
        return "company_not_active"
    if invitation.sent_to_email != employee.email:
        return "email_mismatch"
    return None


async def _hand_over(
    session: AsyncSession,
    *,
    invitation: Invitation,
    employee: Employee,
    company: Company,
    keycloak: KeycloakAdmin,
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
    meta: RequestMeta,
) -> Redeemed:
    # Plain values only from here on: a rollback expires ORM rows, and they must not be reloaded.
    company_id, invitation_id, employee_id = company.id, invitation.id, employee.id
    user_id, email, org_id = employee.keycloak_user_id, employee.email, company.keycloak_org_id
    details = {"employee_id": employee_id}
    await record_separately(
        session_factory,
        AuditEntry(
            "invitation.keycloak_handover_started",
            Outcome.SUCCESS,
            PUBLIC,
            company_id=company_id,
            target_type="invitation",
            target_id=invitation_id,
            details=details,
        ),
        meta,
    )

    # 1. Verify the identity, read-only.
    try:
        user = await keycloak.get_user(user_id)
        member = await keycloak.is_organization_member(org_id, user_id)
        credential_types = await keycloak.credential_types(user_id)
    except KeycloakNotFound:
        user, member, credential_types = None, False, []
    except KeycloakError as exc:
        await _fail(session, session_factory, meta, company_id, invitation_id, details, exc, compensated=None)
        raise TryLater from None
    problem = _identity_problem(user, email, member, credential_types)
    if problem:
        await repo.close_invitation(session, company_id, invitation_id, "revoked")  # redeemed -> revoked
        await _refuse(
            session, meta, company_id, invitation_id, "invitation.redemption_failed", problem, closed=True
        )

    has_passkey = PASSKEY_CREDENTIAL_TYPE in credential_types
    previous = user  # the exact state to restore if anything below fails

    # 2. Change Keycloak, then commit. Any failure until the commit succeeds is compensated.
    try:
        await keycloak.set_user_state(
            user_id,
            enabled=True,
            email_verified=True,  # the employee just proved they read this mailbox
            required_actions=previous.required_actions if has_passkey else (PASSKEY_SETUP_ACTION,),
        )
        if not has_passkey:
            await keycloak.send_passkey_setup_email(
                user_id,
                client_id=settings.portal_client_id,
                redirect_uri=f"{settings.portal_url}/auth/callback",
                lifespan_seconds=int(SETUP_LINK_LIFESPAN.total_seconds()),
            )
        for action, extra in (
            ("invitation.redeemed", {}),
            (
                "invitation.keycloak_handover_succeeded",
                {
                    "setup_email_sent": not has_passkey,
                    "setup_link_lifespan_seconds": None
                    if has_passkey
                    else int(SETUP_LINK_LIFESPAN.total_seconds()),
                },
            ),
        ):
            entry = AuditEntry(
                action,
                Outcome.SUCCESS,
                PUBLIC,
                company_id=company_id,
                target_type="invitation",
                target_id=invitation_id,
                details={**details, **extra},
            )
            await record(session, entry, meta)
        await _commit(session)
    except BaseException as exc:
        compensated = await _restore(keycloak, previous)
        await _fail(
            session, session_factory, meta, company_id, invitation_id, details, exc, compensated=compensated
        )
        if isinstance(exc, (KeycloakError, SQLAlchemyError, OSError)):
            raise TryLater from None
        raise
    return Redeemed("sign_in" if has_passkey else "check_email")


def _identity_problem(
    user: KeycloakUser | None, email: str, member: bool, credential_types: list[str]
) -> str | None:
    if user is None:
        return "keycloak_user_missing"
    if (user.email or "").lower() != email:
        return "keycloak_email_mismatch"
    if not member:
        return "keycloak_user_not_in_company"
    if any(kind != PASSKEY_CREDENTIAL_TYPE for kind in credential_types):
        return "unexpected_credentials"  # e.g. a password: never hand over an account that has one
    return None


async def _commit(session: AsyncSession) -> None:
    await session.commit()


async def _restore(keycloak: KeycloakAdmin, previous: KeycloakUser) -> bool:
    """Put back exactly what was there before - for THIS user only. Never raises."""
    try:
        await keycloak.set_user_state(
            previous.id,
            enabled=previous.enabled,
            email_verified=previous.email_verified,
            required_actions=previous.required_actions,
        )
    except Exception as exc:  # noqa: BLE001 - must not mask the original failure
        logger.error("Compensation failed for a Keycloak user (%s); manual check needed", type(exc).__name__)
        return False
    return True


async def _fail(
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    meta: RequestMeta,
    company_id: uuid.UUID,
    invitation_id: uuid.UUID,
    details: dict,
    exc: BaseException,
    *,
    compensated: bool | None,
) -> None:
    try:
        await session.rollback()  # the claim is undone: the invitation is pending again
    except Exception:  # noqa: BLE001 - a broken connection rolls back by itself
        logger.warning("Rollback after a failed hand-over did not complete cleanly")
    reason = (
        "keycloak_error"
        if isinstance(exc, KeycloakError)
        else "database_error"
        if isinstance(exc, SQLAlchemyError)
        else "unexpected_error"
    )
    await record_separately(
        session_factory,
        AuditEntry(
            "invitation.keycloak_handover_failed",
            Outcome.FAILURE,
            PUBLIC,
            company_id=company_id,
            target_type="invitation",
            target_id=invitation_id,
            reason=reason,
            details={**details, "compensated": compensated, "error": type(exc).__name__},
        ),
        meta,
    )


async def _refuse(
    session: AsyncSession,
    meta: RequestMeta,
    company_id: uuid.UUID | None,
    invitation: Invitation | uuid.UUID | None,
    action: str,
    reason: str,
    *,
    closed: bool = False,
) -> None:
    """Audit why (with the current transaction's context), commit, and raise the generic 410."""
    invitation_id = invitation.id if isinstance(invitation, Invitation) else invitation
    entry = AuditEntry(
        action,
        Outcome.DENIED,
        PUBLIC,
        company_id=company_id,
        target_type="invitation" if invitation_id else None,
        target_id=invitation_id,
        reason=reason,
        details={"invitation_closed": True} if closed else {},
    )
    await record(session, entry, meta)
    await session.commit()
    raise InvitationGone
