"""Back-channel logout (OIDC Back-Channel Logout 1.0; section 24.2, `backchannel.py`; decision P4-D4).

Keycloak POSTs a signed logout token when a Keycloak session ends. A token is accepted only if ALL hold:
* header: `alg` RS256, `typ` exactly `logout+jwt` (measured Keycloak behaviour), a `kid` from the issuer's
  JWKS;
* signature, `iss` exact, `aud` contains this client;
* `iat` present, not in the future, at most 5 minutes old; `exp` present and not passed (30 s tolerance);
* `jti` present - and never seen before (replay cache kept until the token's expiry);
* `events` contains the back-channel-logout event with an object value;
* `sid` present (the clients require session-scoped logout, 4.1), `sub` - if present - a canonical UUID;
* NO `nonce` (the spec forbids it; it would mean an ID token is being replayed as a logout token).

The signature is checked BEFORE the replay cache, so forged tokens cannot fill the cache. A valid token ends
every local session of that `sid` (and that `sub`, when named) and nothing else; a token for a session this
application does not hold is still a success (200) - Keycloak notifies every client of the session, including
the one that started the sign-out.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from demo_apps.oidc.tokens import TokenRejected, TokenVerifier, _canonical_uuid, _number, _session_id

BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
LOGOUT_TOKEN_TYPE = "logout+jwt"  # noqa: S105 - a JWT header type, not a secret
MAX_LOGOUT_TOKEN_AGE_SECONDS = 300
MAX_JTI_LENGTH = 256
DEFAULT_REPLAY_CAPACITY = 50_000


@dataclass(frozen=True, slots=True)
class LogoutClaims:
    session_id: str
    subject: str | None
    jti: str
    expires_at: float


class ReplayCache:
    """Remembers each accepted `jti` until its token could no longer be accepted anyway."""

    def __init__(
        self, *, clock: Callable[[], float] = time.time, capacity: int = DEFAULT_REPLAY_CAPACITY
    ) -> None:
        self._clock = clock
        self._capacity = capacity
        self._seen: dict[str, float] = {}

    def first_use(self, jti: str, *, keep_until: float) -> bool:
        """True exactly once per `jti`. When the cache is full of live entries the token is REFUSED (fail
        closed: only Keycloak can mint valid logout tokens, so this needs an absurd logout rate)."""
        now = self._clock()
        if jti in self._seen and self._seen[jti] > now:
            return False
        if len(self._seen) >= self._capacity:
            self._seen = {k: v for k, v in self._seen.items() if v > now}
            if len(self._seen) >= self._capacity:
                return False
        self._seen[jti] = keep_until
        return True

    def __len__(self) -> int:
        return len(self._seen)


class LogoutTokenVerifier:
    def __init__(self, verifier: TokenVerifier) -> None:
        self._verifier = verifier

    async def verify(self, token: Any) -> LogoutClaims:
        claims = await self._verifier.decode(
            token,
            audience=self._verifier.client_id,
            header_type=LOGOUT_TOKEN_TYPE,
            required=("iss", "aud", "iat", "exp", "jti", "events", "sid"),
            max_lifetime=False,  # freshness is judged by `iat` age below
        )
        now = self._verifier.now()
        if _number(claims["iat"], "invalid_iat") < now - MAX_LOGOUT_TOKEN_AGE_SECONDS - self._verifier.leeway:
            raise TokenRejected("logout_token_too_old")
        if "nonce" in claims:
            raise TokenRejected("logout_token_has_nonce")
        events = claims.get("events")
        if not isinstance(events, dict) or not isinstance(events.get(BACKCHANNEL_EVENT), dict):
            raise TokenRejected("logout_event_missing")
        jti = claims.get("jti")
        if not isinstance(jti, str) or not 1 <= len(jti) <= MAX_JTI_LENGTH:
            raise TokenRejected("invalid_jti")
        subject = claims.get("sub")
        if subject is not None:
            _canonical_uuid(subject, "invalid_subject")
        return LogoutClaims(
            session_id=_session_id(claims.get("sid")),
            subject=subject,
            jti=jti,
            expires_at=_number(claims["exp"], "invalid_exp"),
        )
