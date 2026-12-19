"""FastAPI dependency that turns the Authorization header into a VerifiedToken."""

from __future__ import annotations

import logging
from typing import NoReturn

from fastapi import HTTPException, Request, status

from app.auth.jwks import JwksUnavailableError
from app.auth.tokens import InvalidTokenError, TokenValidator, VerifiedToken

logger = logging.getLogger(__name__)

# One message for every kind of invalid token: telling an attacker WHICH check failed helps them.
REJECTION_DETAIL = "Invalid or expired token"


async def get_verified_token(request: Request) -> VerifiedToken:
    values = request.headers.getlist("authorization")
    if not values:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if len(values) > 1:
        _reject("multiple_authorization_headers")

    scheme, _, credentials = values[0].partition(" ")
    credentials = credentials.strip()
    if scheme.lower() != "bearer" or not credentials or " " in credentials:
        _reject("not_a_bearer_token")

    validator: TokenValidator = request.app.state.token_validator
    try:
        token = await validator.validate(credentials)
    except InvalidTokenError as exc:
        _reject(exc.reason)
    except JwksUnavailableError:
        logger.error("Cannot validate tokens: Keycloak signing keys unavailable")
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, detail="Authentication service unavailable"
        ) from None

    request.state.verified_token = token
    return token


def _reject(reason: str) -> NoReturn:
    # The reason goes to the server log. The token itself is never logged.
    logger.info("Bearer token rejected: %s", reason)
    raise HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        detail=REJECTION_DETAIL,
        headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
    )
