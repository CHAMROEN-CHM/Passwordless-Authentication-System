"""ID-, access- and logout-token verification for the demo applications (section 24.2, `tokens.py`).

PyJWT verifies the RS256 signature, the issuer and (where it applies) the audience. The TIME checks are done
here, with an injected clock, so every expiry rule is testable with a fake clock: `exp` not passed and
`iat`/`nbf` not in the future (each with the clock-skew tolerance), and `exp - iat` never above the policy
maximum (no tolerance there).

Only `alg` and `kid` are read from a token's header; `jku`, `x5u`, `jwk` and `x5c` are ignored - keys come
ONLY from the configured issuer's JWKS. Every refusal carries a short `reason` for server logs; no token or
claim value is ever put into a reason, an exception message or a page.
"""

from __future__ import annotations

import hmac
import math
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

import jwt
from jwt import PyJWK

from app.auth.jwks import JwksUnavailableError
from demo_apps.oidc.provider import ProviderUnavailable

ALLOWED_ALGORITHMS = ("RS256",)
MAX_TOKEN_BYTES = 16 * 1024
ORGANIZATION_ALIAS = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
MAX_NAME_LENGTH = 200
Clock = Callable[[], float]


class TokenRejected(Exception):
    """The token (or the token response) must not be trusted. `reason` is for server logs only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class AccessDenied(Exception):
    """The tokens are genuine, but this person may not use this application (organization or role)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class SigningKeys(Protocol):
    async def get_signing_key(self, kid: str) -> PyJWK | None: ...


@dataclass(frozen=True, slots=True)
class Organization:
    alias: str
    id: uuid.UUID


@dataclass(frozen=True, slots=True)
class Identity:
    """What a verified sign-in proves. Built only from tokens that passed every check below."""

    subject: str  # Keycloak user id (canonical UUID string)
    session_id: str  # Keycloak SSO session id (`sid`) - the key for back-channel logout
    organization: Organization
    roles: frozenset[str]  # this application's client roles
    name: str  # display name (escaped when shown)
    auth_time: int


class TokenVerifier:
    def __init__(
        self,
        *,
        keys: SigningKeys,
        issuer: str,
        client_id: str,
        clock: Clock = time.time,
        leeway_seconds: int = 30,
        max_lifetime_seconds: int = 300,
    ) -> None:
        self._keys = keys
        self._issuer = issuer
        self._client_id = client_id
        self._clock = clock
        self._leeway = leeway_seconds
        self._max_lifetime = max_lifetime_seconds

    @property
    def client_id(self) -> str:
        return self._client_id

    # ------------------------------------------------------------------ shared steps

    async def decode(
        self,
        token: Any,
        *,
        audience: str | None,
        header_type: str | None = None,
        required: tuple[str, ...] = ("iss", "exp", "iat"),
        max_lifetime: bool = True,
    ) -> dict[str, Any]:
        """Signature, issuer, audience (when given), required claims and times. Returns the verified
        claims."""
        if not isinstance(token, str) or not token:
            raise TokenRejected("missing")
        if len(token.encode("utf-8", "replace")) > MAX_TOKEN_BYTES:
            raise TokenRejected("too_large")
        if token.count(".") != 2:
            raise TokenRejected("malformed")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:  # DecodeError, and InvalidTokenError for e.g. a non-string kid (review F3)
            raise TokenRejected("malformed") from None
        if header.get("alg") not in ALLOWED_ALGORITHMS:
            raise TokenRejected("algorithm_not_allowed")
        if header_type is not None and header.get("typ") != header_type:
            raise TokenRejected("wrong_header_type")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise TokenRejected("missing_kid")
        try:
            key = await self._keys.get_signing_key(kid)
        except JwksUnavailableError:
            raise ProviderUnavailable("signing_keys_unavailable") from None
        if key is None:
            raise TokenRejected("unknown_kid")
        try:
            claims = jwt.decode(
                token,
                key.key,
                algorithms=list(ALLOWED_ALGORITHMS),
                issuer=self._issuer,
                audience=audience,
                options={
                    "require": list(required),
                    "verify_aud": audience is not None,
                    # Times are checked below with the injected clock (testable, one policy for all tokens).
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
        except jwt.InvalidAudienceError:
            raise TokenRejected("wrong_audience") from None
        except jwt.InvalidIssuerError:
            raise TokenRejected("wrong_issuer") from None
        except jwt.MissingRequiredClaimError as exc:
            raise TokenRejected(f"missing_claim:{exc.claim}") from None
        except jwt.InvalidSignatureError:
            raise TokenRejected("bad_signature") from None
        except jwt.InvalidTokenError:
            raise TokenRejected("invalid") from None
        self._check_times(claims, max_lifetime=max_lifetime)
        return claims

    def _check_times(self, claims: dict[str, Any], *, max_lifetime: bool) -> None:
        now = self._clock()
        issued_at = _number(claims.get("iat"), "invalid_iat")
        expires_at = _number(claims.get("exp"), "invalid_exp")
        if expires_at <= now - self._leeway:
            raise TokenRejected("expired")
        if issued_at > now + self._leeway:
            raise TokenRejected("issued_in_future")
        if "nbf" in claims and _number(claims["nbf"], "invalid_nbf") > now + self._leeway:
            raise TokenRejected("not_yet_valid")
        if expires_at <= issued_at:
            raise TokenRejected("exp_not_after_iat")
        if max_lifetime and expires_at - issued_at > self._max_lifetime:  # no tolerance here, on purpose
            raise TokenRejected("lifetime_too_long")

    def now(self) -> float:
        return self._clock()

    @property
    def leeway(self) -> int:
        return self._leeway

    # ------------------------------------------------------------------ the three token types

    async def verify_id_token(self, token: Any, *, expected_nonce: str | None) -> dict[str, Any]:
        """ID token from THIS application's token-endpoint answer. `expected_nonce` None = a renewal answer,
        where a nonce, if present, is compared by the caller."""
        claims = await self.decode(
            token, audience=self._client_id, required=("iss", "aud", "exp", "iat", "sub", "azp", "typ", "sid")
        )
        if claims.get("typ") != "ID":
            raise TokenRejected("wrong_token_type")
        if claims.get("azp") != self._client_id:
            raise TokenRejected("wrong_authorized_party")
        _canonical_uuid(claims.get("sub"), "invalid_subject")
        _session_id(claims.get("sid"))
        if expected_nonce is not None:
            nonce = claims.get("nonce")
            if not isinstance(nonce, str) or not hmac.compare_digest(nonce.encode(), expected_nonce.encode()):
                raise TokenRejected("nonce_mismatch")
        if "auth_time" in claims:
            _number(claims["auth_time"], "invalid_auth_time")
        else:
            raise TokenRejected("missing_claim:auth_time")
        return claims

    async def verify_access_token(self, token: Any) -> dict[str, Any]:
        """Access token from the token endpoint (E7). Its audience is not this application (Keycloak only adds
        clients whose roles it carries), so the authorized party is what binds it to this client."""
        claims = await self.decode(token, audience=None, required=("iss", "exp", "iat", "sub", "azp", "typ"))
        if claims.get("typ") != "Bearer":
            raise TokenRejected("wrong_token_type")
        if claims.get("azp") != self._client_id:
            raise TokenRejected("wrong_authorized_party")
        _canonical_uuid(claims.get("sub"), "invalid_subject")
        if "sid" in claims:
            _session_id(claims.get("sid"))
        return claims

    def identity(
        self, id_claims: dict[str, Any], access_claims: dict[str, Any], *, required_role: str
    ) -> Identity:
        """Combine two VERIFIED token claim sets into what the application may rely on."""
        if id_claims.get("sub") != access_claims.get("sub"):
            raise TokenRejected("subject_mismatch")
        session_id = _session_id(id_claims.get("sid"))
        if "sid" in access_claims and access_claims.get("sid") != session_id:
            raise TokenRejected("session_mismatch")
        organization = parse_organization(id_claims.get("organization"))
        if parse_organization(access_claims.get("organization")) != organization:
            raise TokenRejected("organization_mismatch")
        roles = client_roles(access_claims, self._client_id)
        if required_role not in roles:
            raise AccessDenied("missing_role")
        name = id_claims.get("name") or id_claims.get("preferred_username") or ""
        if not isinstance(name, str):
            name = ""
        return Identity(
            subject=id_claims["sub"],
            session_id=session_id,
            organization=organization,
            roles=roles,
            name=name[:MAX_NAME_LENGTH],
            auth_time=int(id_claims["auth_time"]),
        )


def parse_organization(raw: Any) -> Organization:
    """Exactly ONE `{alias: {"id": uuid}}` entry - the API's rule (Phase 2). Keycloak issues NO claim for a
    member of two organizations (measured, section 21), which is refused here like any other missing claim."""
    if raw is None:
        raise AccessDenied("organization_missing")
    if not isinstance(raw, dict):
        raise TokenRejected("organization_malformed")
    if len(raw) != 1:
        raise AccessDenied("organization_count_invalid")  # zero, or ambiguous (two or more)
    alias, details = next(iter(raw.items()))
    if not isinstance(alias, str) or not ORGANIZATION_ALIAS.fullmatch(alias) or not isinstance(details, dict):
        raise TokenRejected("organization_malformed")
    organization_id = _canonical_uuid(details.get("id"), "organization_malformed")
    return Organization(alias=alias, id=uuid.UUID(organization_id))


def client_roles(access_claims: dict[str, Any], client_id: str) -> frozenset[str]:
    """`resource_access.<client>.roles` - only THIS application's roles count (never another client's)."""
    resource_access = access_claims.get("resource_access")
    if resource_access is None:
        return frozenset()
    if not isinstance(resource_access, dict):
        raise TokenRejected("resource_access_malformed")
    entry = resource_access.get(client_id)
    if entry is None:
        return frozenset()
    roles = entry.get("roles") if isinstance(entry, dict) else None
    if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
        raise TokenRejected("resource_access_malformed")
    return frozenset(roles)


def _number(value: Any, reason: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TokenRejected(reason)
    number = float(value)
    if not math.isfinite(number):  # JSON parsers accept NaN/Infinity; NaN would pass every comparison
        raise TokenRejected(reason)
    return number


def _canonical_uuid(value: Any, reason: str) -> str:
    if not isinstance(value, str):
        raise TokenRejected(reason)
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise TokenRejected(reason) from None
    if str(parsed) != value:  # reject "{...}", upper-case and hyphen-less spellings
        raise TokenRejected(reason)
    return value


def _session_id(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or not value.isprintable() or " " in value:
        raise TokenRejected("invalid_session_id")
    return value
