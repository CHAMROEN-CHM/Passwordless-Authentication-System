"""Access-token validation (docs/phase-2-design.md, section 1).

The rest of the application never sees a raw token: it receives a VerifiedToken whose fields have
all been checked. Cryptographic verification is done by PyJWT; this module decides WHICH key and
algorithm are acceptable and which claims are required.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import jwt

from app.auth.jwks import JwksCache

ALLOWED_ALGORITHMS = ("RS256",)
REQUIRED_CLAIMS = ("exp", "iat", "iss", "aud", "sub", "azp", "typ")
MAX_TOKEN_BYTES = 8 * 1024
ORGANIZATION_ALIAS = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
# Keycloak's user-session id (`sid`). Only used as a Keycloak admin path segment (R-M2), so only a plain,
# URL-safe shape is accepted; anything else is treated as "no session id" (the caller then fails safe).
SESSION_ID = re.compile(r"^[A-Za-z0-9_-]{1,255}$")  # no "." or "/": never a path trick like ".."


class InvalidTokenError(Exception):
    """The token must be rejected. `reason` is for server logs only - never sent to the client."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class OrganizationClaim:
    alias: str
    id: uuid.UUID


@dataclass(frozen=True, slots=True)
class VerifiedToken:
    subject: uuid.UUID  # Keycloak user id ("sub")
    client_id: str  # the client the token was issued to ("azp")
    organization: OrganizationClaim | None
    issued_at: datetime
    expires_at: datetime
    auth_time: datetime | None  # when the user last actually authenticated (used for step-up later)
    session_id: str | None = None  # Keycloak's session of this sign-in (`sid`), if present and well-formed


class TokenValidator:
    def __init__(
        self,
        *,
        jwks: JwksCache,
        issuer: str,
        audience: str,
        allowed_clients: Iterable[str],
        leeway_seconds: int = 30,
        max_lifetime_seconds: int = 300,
    ) -> None:
        self._jwks = jwks
        self._issuer = issuer
        self._audience = audience
        self._allowed_clients = frozenset(allowed_clients)
        self._leeway = leeway_seconds  # clock-skew tolerance for exp / iat / nbf only
        self._max_lifetime = max_lifetime_seconds  # policy: exp - iat, never extended by the leeway

    async def validate(self, token: str) -> VerifiedToken:
        # Steps 1-2: cheap structural checks before any cryptography.
        if len(token.encode("utf-8", "replace")) > MAX_TOKEN_BYTES:
            raise InvalidTokenError("too_large")
        if token.count(".") != 2:
            raise InvalidTokenError("malformed")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.DecodeError:
            raise InvalidTokenError("malformed") from None

        # Only "alg" and "kid" are read from the unverified header. "jku", "x5u", "jwk" and "x5c"
        # (which say "fetch my key from here" / "here is my key") are deliberately ignored.
        if header.get("alg") not in ALLOWED_ALGORITHMS:
            raise InvalidTokenError("algorithm_not_allowed")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise InvalidTokenError("missing_kid")

        # Step 3: the key must be one Keycloak publishes for signing.
        signing_key = await self._jwks.get_signing_key(kid)
        if signing_key is None:
            raise InvalidTokenError("unknown_kid")

        # Steps 4-5: signature, expiry, issuer, audience, required claims (PyJWT).
        try:
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=list(ALLOWED_ALGORITHMS),
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": list(REQUIRED_CLAIMS)},
            )
        except jwt.ExpiredSignatureError:
            raise InvalidTokenError("expired") from None
        except jwt.ImmatureSignatureError:
            raise InvalidTokenError("not_yet_valid") from None
        except jwt.InvalidAudienceError:
            raise InvalidTokenError("wrong_audience") from None
        except jwt.InvalidIssuerError:
            raise InvalidTokenError("wrong_issuer") from None
        except jwt.MissingRequiredClaimError as exc:
            raise InvalidTokenError(f"missing_claim:{exc.claim}") from None
        except jwt.InvalidSignatureError:
            raise InvalidTokenError("bad_signature") from None
        except jwt.InvalidTokenError:
            raise InvalidTokenError("invalid") from None

        # Step 5b: maximum lifetime. Even a genuinely signed token is refused if it was issued to
        # live longer than our policy allows (e.g. after a realm misconfiguration or a stolen
        # long-lived token). PyJWT has already checked iat is not in the future and exp has not passed.
        self._check_lifetime(claims)
        return self._build(claims)

    def _check_lifetime(self, claims: dict[str, Any]) -> None:
        issued_at = _timestamp(claims["iat"], "invalid_iat").timestamp()
        expires_at = _timestamp(claims["exp"], "invalid_exp").timestamp()
        if expires_at <= issued_at:
            raise InvalidTokenError("exp_not_after_iat")
        if expires_at - issued_at > self._max_lifetime:  # no leeway here, on purpose
            raise InvalidTokenError("lifetime_too_long")

    def _build(self, claims: dict[str, Any]) -> VerifiedToken:
        # Step 6: an access token - not an ID token ("ID") or refresh token ("Refresh").
        if claims.get("typ") != "Bearer":
            raise InvalidTokenError("wrong_token_type")
        # Step 7: issued to a client allowed to call this API.
        client_id = claims.get("azp")
        if client_id not in self._allowed_clients:
            raise InvalidTokenError("client_not_allowed")
        # Step 8: a well-formed user id.
        subject = _canonical_uuid(claims.get("sub"), "invalid_subject")
        # Step 9: organization claim shape (membership itself is checked against the DB later).
        organization = _parse_organization(claims.get("organization"))

        return VerifiedToken(
            subject=subject,
            client_id=client_id,
            organization=organization,
            issued_at=_timestamp(claims["iat"], "invalid_iat"),
            expires_at=_timestamp(claims["exp"], "invalid_exp"),
            auth_time=_timestamp(claims["auth_time"], "invalid_auth_time") if "auth_time" in claims else None,
            session_id=_session_id(claims.get("sid")),
        )


def _session_id(value: Any) -> str | None:
    """Never a reason to refuse an otherwise valid token: a missing or odd `sid` just means "unknown"."""
    return value if isinstance(value, str) and SESSION_ID.fullmatch(value) else None


def _canonical_uuid(value: Any, reason: str) -> uuid.UUID:
    if not isinstance(value, str):
        raise InvalidTokenError(reason)
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise InvalidTokenError(reason) from None
    if str(parsed) != value:  # reject "{...}", upper-case and hyphen-less spellings
        raise InvalidTokenError(reason)
    return parsed


def _timestamp(value: Any, reason: str) -> datetime:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise InvalidTokenError(reason)
    return datetime.fromtimestamp(value, tz=UTC)


def _parse_organization(raw: Any) -> OrganizationClaim | None:
    """Phase 2 rule: no claim, or exactly ONE {alias: {"id": uuid}} entry."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise InvalidTokenError("organization_malformed")
    if len(raw) != 1:
        raise InvalidTokenError("organization_count_invalid")  # zero, or ambiguous (two or more)
    alias, details = next(iter(raw.items()))
    if not isinstance(alias, str) or not ORGANIZATION_ALIAS.fullmatch(alias) or not isinstance(details, dict):
        raise InvalidTokenError("organization_malformed")
    return OrganizationClaim(alias=alias, id=_canonical_uuid(details.get("id"), "organization_malformed"))
