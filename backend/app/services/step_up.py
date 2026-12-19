"""Step-up authentication (RFC 9470): some actions need a sign-in that is under 5 minutes old.

Used by removing your own passkey and the IT passkey reset (step 3.7, app/services/passkeys.py) and by
approving a privileged access request (Phase 6, app/services/privileged_access.py). Keycloak performs the
sign-in; this only reads the verified access token's `auth_time` (K17). Too old, missing or in the future:
401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age=300`, and the portal
signs in again with max_age=0.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status

from app.services.context import ServiceContext

logger = logging.getLogger(__name__)

STEP_UP_MAX_AGE = timedelta(seconds=300)
STEP_UP_FUTURE_TOLERANCE = timedelta(seconds=30)  # the token validator's clock-skew leeway
STEP_UP_DETAIL = "A recent sign-in is required"
STEP_UP_CHALLENGE = (
    'Bearer error="insufficient_user_authentication", '
    'error_description="A recent sign-in is required", max_age=300'
)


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
