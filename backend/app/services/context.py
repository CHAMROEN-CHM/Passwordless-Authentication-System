"""Shared plumbing for services: who is acting, auditing, and turning failures into HTTP answers."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, NoReturn, TypeVar

from fastapi import HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.service import AuditEntry, Outcome, RequestMeta, record, record_separately
from app.authz.principal import Principal, TenantPrincipal, deny
from app.keycloak.admin import (
    HR_APP_NOT_CONFIGURED,
    HrAppSetupError,
    KeycloakAdmin,
    KeycloakConflict,
    KeycloakError,
)

logger = logging.getLogger(__name__)
T = TypeVar("T")

NOT_FOUND = "Not found"  # also the answer for ANOTHER company's ids: never reveal they exist
IDP_UNAVAILABLE = "Identity provider unavailable, please try again"
# Phase 5 (D4/D5): the 409 `detail` codes when HR access cannot be changed. Like the activation codes,
# the portal turns each into its own fixed text. The audit event keeps the precise reason.
HR_APP_NOT_SET_UP = "hr_app_not_set_up"  # no HR application client is configured here
HR_APP_SETUP_UNVERIFIED = "hr_app_setup_unverified"  # its client or role could not be verified: no change


@dataclass
class ServiceContext:
    request: Request
    session: AsyncSession
    principal: Principal
    keycloak: KeycloakAdmin

    @classmethod
    def build(cls, request: Request, session: AsyncSession, principal: Principal) -> ServiceContext:
        return cls(request, session, principal, request.app.state.keycloak_admin)

    @property
    def meta(self) -> RequestMeta:
        return RequestMeta.from_request(self.request)

    @property
    def tenant(self) -> TenantPrincipal:
        if not isinstance(self.principal, TenantPrincipal):  # tenant permissions are never granted to others
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Access denied")
        return self.principal

    async def audit(
        self,
        action: str,
        *,
        company_id: uuid.UUID,
        target_type: str,
        target_id: uuid.UUID,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Success event, written in the SAME transaction as the change."""
        entry = AuditEntry(
            action,
            Outcome.SUCCESS,
            self.principal.actor,
            company_id=company_id,
            target_type=target_type,
            target_id=target_id,
            details=details or {},
        )
        await record(self.session, entry, self.meta)

    def not_found(self) -> NoReturn:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail=NOT_FOUND)

    def conflict(self, detail: str) -> NoReturn:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=detail)

    async def violation(self, reason: str, *, company_id: uuid.UUID, target_id: uuid.UUID) -> NoReturn:
        """A business rule (R1-R7) forbids this: 403 + authz.denied audit event."""
        await deny(
            self.request,
            self.session,
            action="authz.denied",
            reason=reason,
            actor=self.principal.actor,
            company_id=company_id,
            details={"target_id": target_id},
        )

    async def call_keycloak(
        self,
        action: str,
        call: Callable[[], Awaitable[T]],
        *,
        company_id: uuid.UUID | None,
        target_type: str,
        target_id: uuid.UUID | None,
    ) -> T:
        """Run one Keycloak call; on failure undo the request's DB work, audit, answer 503 - or 409 when the
        HR application is not set up / cannot be verified (a configuration problem, not an outage)."""
        try:
            return await call()
        except KeycloakConflict:
            raise
        except KeycloakError as exc:
            setup = exc if isinstance(exc, HrAppSetupError) else None
            logger.warning("Keycloak call for %s failed: %s", action, exc)
            await self.session.rollback()
            await record_separately(
                self.request.app.state.session_factory,
                AuditEntry(
                    action,
                    Outcome.FAILURE,
                    self.principal.actor,
                    company_id=company_id,
                    target_type=target_type,
                    target_id=target_id,
                    reason=setup.reason if setup else "keycloak_unavailable",
                ),
                self.meta,
            )
            if setup is None:
                raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, detail=IDP_UNAVAILABLE) from None
            detail = HR_APP_NOT_SET_UP if setup.reason == HR_APP_NOT_CONFIGURED else HR_APP_SETUP_UNVERIFIED
            raise HTTPException(status.HTTP_409_CONFLICT, detail=detail) from None


async def best_effort(description: str, call: Callable[[], Awaitable[Any]]) -> None:
    """Compensation step: never mask the original error."""
    try:
        await call()
    except Exception:
        logger.exception("Compensation failed: %s (manual cleanup may be needed)", description)
