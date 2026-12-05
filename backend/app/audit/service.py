"""Audit service (docs/phase-2-design.md, section 7).

* record():            write in the CURRENT transaction - used for successful changes, so the change
                       and its audit row are committed together or not at all.
* record_separately(): write in a NEW transaction - used for denied/failed actions, whose main
                       transaction is rolled back. It never raises (the 403/5xx must still be sent).
"""

from __future__ import annotations

import ipaddress
import logging
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from fastapi import Request
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.redaction import sanitize_details
from app.db.models import AuditEvent
from app.db.tenant import set_tenant_context, set_user_context

logger = logging.getLogger(__name__)


class Outcome(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    FAILURE = "failure"


class ActorType(StrEnum):
    EMPLOYEE = "employee"
    PLATFORM_ADMIN = "platform_admin"
    SYSTEM = "system"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Actor:
    type: ActorType
    id: uuid.UUID | None = None  # employee id or platform-admin id
    sub: uuid.UUID | None = None  # Keycloak user id


@dataclass(frozen=True)
class RequestMeta:
    request_id: uuid.UUID
    ip_address: str | None = None
    user_agent: str | None = None

    @classmethod
    def from_request(cls, request: Request) -> RequestMeta:
        request_id = getattr(request.state, "request_id", None) or uuid.uuid4()
        user_agent = request.headers.get("user-agent")
        return cls(
            request_id=request_id,
            # Direct peer only. X-Forwarded-For is NOT trusted (it is client-controlled) until a
            # trusted reverse proxy is configured (Phase 7).
            ip_address=_valid_ip(request.client.host if request.client else None),
            user_agent=user_agent[:256] if user_agent else None,
        )


def _valid_ip(value: str | None) -> str | None:
    """An unparseable address must never cost us the audit record (the column type is inet)."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


@dataclass(frozen=True)
class AuditEntry:
    action: str
    outcome: Outcome
    actor: Actor
    company_id: uuid.UUID | None = None
    target_type: str | None = None
    target_id: uuid.UUID | None = None
    reason: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


async def record(session: AsyncSession, entry: AuditEntry, meta: RequestMeta) -> None:
    """Insert one audit row in the session's current transaction (tenant context already set)."""
    await session.execute(
        insert(AuditEvent.__table__).values(  # only the columns the runtime role may insert
            company_id=entry.company_id,
            actor_type=entry.actor.type.value,
            actor_id=entry.actor.id,
            actor_sub=entry.actor.sub,
            action=entry.action,
            target_type=entry.target_type,
            target_id=entry.target_id,
            outcome=entry.outcome.value,
            reason=entry.reason[:200] if entry.reason else None,
            request_id=meta.request_id,
            ip_address=meta.ip_address,
            user_agent=meta.user_agent,
            details=sanitize_details(entry.details),
        )
    )


async def record_separately(
    session_factory: async_sessionmaker[AsyncSession], entry: AuditEntry, meta: RequestMeta
) -> None:
    """Write in a fresh transaction with matching context. Logs (never raises) on failure."""
    try:
        async with session_factory() as session, session.begin():
            if entry.actor.sub is not None:
                await set_user_context(session, entry.actor.sub)
            if entry.company_id is not None:
                await set_tenant_context(session, entry.company_id)
            await record(session, entry, meta)
    except Exception:
        logger.exception("Could not write audit event %s (%s)", entry.action, entry.outcome.value)
