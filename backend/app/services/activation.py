"""Activation: an invited employee becomes active (step 3.5, docs/phase-3-design.md section 6).

Every fact comes from an authoritative source, never from the client (the route accepts no body):
* WHO is calling and WHEN they last really authenticated: the verified token (`sub`, Keycloak's
  `auth_time` - never `iat`, which is only when this particular token was minted);
* the invitation and its timestamps: our database, judged by the DATABASE clock;
* whether a passkey exists: Keycloak itself, asked live by the API's service account.

One database transaction, the commit comes last. Keycloak is only READ here (the account was enabled
when the invitation was redeemed), so there is nothing to undo in Keycloak if anything fails:
1. Lock the employee row. Already active -> nothing to do (a repeated call is harmless).
2. Lock their redeemed invitation. None -> 409 invitation_not_redeemed.
3. Redeemed more than 30 minutes ago -> close it 'expired' -> 409 activation_window_expired (HR resends).
4. auth_time missing, or earlier than the redemption (60 s clock tolerance) -> 409 sign_in_again. An old
   token - e.g. one issued before an IT passkey reset - cannot finish anybody's activation.
5. Keycloak: the account exists, is enabled, has our e-mail and holds NOTHING but passkeys; otherwise the
   invitation is closed 'revoked' -> 409 account_needs_review. No passkey yet -> 409 passkey_missing
   (the invitation stays redeemed, so the person can simply try again within the window).
6. Complete the invitation, THEN activate the employee (migration 0005 refuses the second without the
   first in this same transaction, and writes activated_at from the database clock), record the
   passkeys' public ids as the known baseline, audit, COMMIT.

The 409 codes describe only the caller's OWN onboarding state; nothing about any other account.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import repositories as repo
from app.audit.service import AuditEntry, Outcome, RequestMeta, record, record_separately
from app.authz.principal import OnboardingPrincipal
from app.keycloak.admin import KeycloakAdmin, KeycloakError, KeycloakNotFound, KeycloakUser, PasskeyInventory

logger = logging.getLogger(__name__)

AUTH_TIME_TOLERANCE = timedelta(seconds=60)  # Keycloak's clock vs the database's (approved 2026-11-23)
LABEL_MAX = 100  # known_passkeys.label CHECK
TRY_LATER = "Please try again in a few minutes."


class ActivationRefused(Exception):
    """409 with a code about the caller's own onboarding state."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class NoLongerAllowed(Exception):
    """The employee's status changed after the request was authenticated (e.g. suspended meanwhile)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class TryLater(Exception):
    """Keycloak or the database failed; nothing was kept."""


@dataclass(frozen=True)
class Activated:
    already_active: bool


async def activate(
    session: AsyncSession,
    principal: OnboardingPrincipal,
    *,
    keycloak: KeycloakAdmin,
    session_factory: async_sessionmaker[AsyncSession],
    meta: RequestMeta,
) -> Activated:
    company_id, employee_id = principal.company_id, principal.employee_id
    audit = _Audit(session, session_factory, meta, principal)

    # 1. The employee, locked; fresh values (the status may have changed since authentication).
    employee = await repo.lock_employee(session, company_id, employee_id)
    if employee is None or employee.status not in ("invited", "active"):
        raise NoLongerAllowed(f"employee_{employee.status if employee else 'missing'}")
    if employee.status == "active":
        return Activated(already_active=True)
    user_id, email = employee.keycloak_user_id, employee.email

    # 2. Their redeemed invitation, locked.
    invitation = await repo.lock_redeemed_invitation(session, company_id, employee_id)
    if invitation is None:
        await audit.refused("no_redeemed_invitation", invitation_id=None)
        raise ActivationRefused("invitation_not_redeemed")
    invitation_id, purpose, redeemed_at = invitation.id, invitation.purpose, invitation.redeemed_at

    # 3. The 30-minute activation window, by the database clock.
    if await repo.activation_window_passed(session, company_id, invitation_id):
        await repo.close_invitation(session, company_id, invitation_id, "expired")
        await audit.event(
            "invitation.expired", Outcome.DENIED, "invitation", invitation_id, "activation_window"
        )
        await audit.refused("activation_window_expired", invitation_id=invitation_id, closed="expired")
        raise ActivationRefused("activation_window_expired")

    # 4. The person must have really authenticated AFTER the invitation was redeemed.
    if principal.auth_time is None:
        await audit.refused("auth_time_missing", invitation_id=invitation_id)
        raise ActivationRefused("sign_in_again")
    if principal.auth_time < redeemed_at - AUTH_TIME_TOLERANCE:
        await audit.refused("authenticated_before_redemption", invitation_id=invitation_id)
        raise ActivationRefused("sign_in_again")

    # 5. Ask Keycloak - the authority - live. Read-only.
    try:
        user: KeycloakUser | None = await keycloak.get_user(user_id)
        inventory = await keycloak.passkey_inventory(user_id)
    except KeycloakNotFound:
        user, inventory = None, PasskeyInventory(passkeys=(), other_credential_types=())
    except KeycloakError as exc:
        await audit.failed("keycloak_error", exc, invitation_id)
        raise TryLater from None
    problem = _identity_problem(user, email, inventory)
    if problem:
        await repo.close_invitation(session, company_id, invitation_id, "revoked")
        await audit.refused(problem, invitation_id=invitation_id, closed="revoked")
        raise ActivationRefused("account_needs_review")
    if not inventory.passkeys:
        await audit.refused("passkey_missing", invitation_id=invitation_id)
        raise ActivationRefused("passkey_missing")

    # 6. Complete, activate, record the baseline, audit - one transaction.
    try:
        if not await repo.complete_invitation(session, company_id, invitation_id):
            raise RuntimeError("the locked invitation was not 'redeemed' any more")
        if await repo.activate_employee(session, company_id, employee_id) is None:
            raise RuntimeError("the locked employee was not 'invited' any more")
        await repo.record_known_passkeys(
            session,
            company_id,
            employee_id,
            [(p.id, p.label[:LABEL_MAX] if p.label else None) for p in inventory.passkeys],
        )
        details = {
            "invitation_id": invitation_id,
            "purpose": purpose,
            "passkey_count": len(inventory.passkeys),
        }
        await audit.event("employee.activated", Outcome.SUCCESS, "employee", employee_id, None, details)
        await audit.event(
            "invitation.completed",
            Outcome.SUCCESS,
            "invitation",
            invitation_id,
            None,
            {"employee_id": employee_id},
        )
        await session.commit()
    except (SQLAlchemyError, RuntimeError) as exc:
        await audit.failed("database_error", exc, invitation_id)
        raise TryLater from None
    return Activated(already_active=False)


def _identity_problem(user: KeycloakUser | None, email: str, inventory: PasskeyInventory) -> str | None:
    if user is None:
        return "keycloak_user_missing"
    if not user.enabled:
        return "keycloak_user_disabled"
    if (user.email or "").lower() != email:
        return "keycloak_email_mismatch"
    if inventory.other_credential_types:
        return "unexpected_credentials"  # e.g. a password: never activate an account that has one
    return None


@dataclass
class _Audit:
    session: AsyncSession
    session_factory: async_sessionmaker[AsyncSession]
    meta: RequestMeta
    principal: OnboardingPrincipal

    async def event(
        self,
        action: str,
        outcome: Outcome,
        target_type: str,
        target_id: uuid.UUID,
        reason: str | None,
        details: dict[str, Any] | None = None,
    ) -> None:
        entry = AuditEntry(
            action,
            outcome,
            self.principal.actor,
            company_id=self.principal.company_id,
            target_type=target_type,
            target_id=target_id,
            reason=reason,
            details=details or {},
        )
        await record(self.session, entry, self.meta)

    async def refused(
        self, reason: str, *, invitation_id: uuid.UUID | None, closed: str | None = None
    ) -> None:
        """Record why (closing an invitation, if any, is part of the same transaction) and commit."""
        details: dict[str, Any] = {"invitation_id": invitation_id}
        if closed:
            details["invitation_closed"] = closed
        await self.event(
            "employee.activation_refused",
            Outcome.DENIED,
            "employee",
            self.principal.employee_id,
            reason,
            details,
        )
        await self.session.commit()

    async def failed(self, reason: str, exc: BaseException, invitation_id: uuid.UUID) -> None:
        try:
            await self.session.rollback()  # nothing of this attempt is kept
        except Exception:  # noqa: BLE001 - a broken connection rolls back by itself
            logger.warning("Rollback after a failed activation did not complete cleanly")
        await record_separately(
            self.session_factory,
            AuditEntry(
                "employee.activation_failed",
                Outcome.FAILURE,
                self.principal.actor,
                company_id=self.principal.company_id,
                target_type="employee",
                target_id=self.principal.employee_id,
                reason=reason,
                details={"invitation_id": invitation_id, "error": type(exc).__name__},
            ),
            self.meta,
        )
