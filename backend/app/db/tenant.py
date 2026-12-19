"""The ONLY place that sets the database tenant context (docs/phase-2-design.md, section 3).

Always transaction-scoped (`set_config(..., true)` = SET LOCAL) and always with bind parameters,
so the context disappears at COMMIT/ROLLBACK and can never leak to another request.
"""

from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

_SET_USER = text("SELECT set_config('app.user_sub', :value, true)")
_SET_COMPANY = text("SELECT set_config('app.company_id', :value, true)")
_SET_INVITATION_HASH = text("SELECT set_config('app.invitation_hash', :value, true)")


async def set_user_context(session: AsyncSession, user_sub: uuid.UUID) -> None:
    await session.execute(_SET_USER, {"value": str(user_sub)})


async def set_tenant_context(session: AsyncSession, company_id: uuid.UUID) -> None:
    await session.execute(_SET_COMPANY, {"value": str(company_id)})


async def set_invitation_lookup_context(session: AsyncSession, token_hash: bytes) -> None:
    """Public redeem endpoint only: RLS then shows exactly the ONE invitation with this SHA-256 digest
    (read-only); nothing else becomes visible until the tenant context is set from that row."""
    await session.execute(_SET_INVITATION_HASH, {"value": token_hash.hex()})
