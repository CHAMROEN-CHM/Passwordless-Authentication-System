"""The refresh backstop (section 24.2, `freshness.py`; decision P4-D4).

Before a signed-in request is served, an expired access token (5 minutes) is renewed with the session's
refresh token. Keycloak's answer is the session's heartbeat:
* `invalid_grant`  -> the Keycloak session has ended (signed out elsewhere, admin logout, user disabled, a
  missed back-channel notification ...) -> the local session ends;
* renewed tokens   -> verified like the originals; the subject, Keycloak session and organization must be
  unchanged and the role still present - so a role or organization removed in Keycloak ends the session within
  the access-token lifetime;
* no usable answer -> nothing is served (503), the local session is kept for a later retry.

Keycloak rotates refresh tokens and treats a reused one as theft, refusing EVERY refresh token of the client
in that session (measured, K22). Renewal is therefore single-flight per session: concurrent requests wait for
one renewal instead of racing with the same refresh token.
"""

from __future__ import annotations

import hmac

from demo_apps.oidc.config import RelyingPartySettings
from demo_apps.oidc.flow import parse_token_set, token_request
from demo_apps.oidc.provider import Provider
from demo_apps.oidc.sessions import SignedIn
from demo_apps.oidc.tokens import AccessDenied, TokenRejected, TokenVerifier, client_roles, parse_organization


class SessionEnded(Exception):
    """The Keycloak session behind this local session is gone (or no longer grants access)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


async def ensure_fresh(
    signed_in: SignedIn, *, settings: RelyingPartySettings, provider: Provider, verifier: TokenVerifier
) -> bool:
    """Returns True when a renewal happened. Raises SessionEnded or ProviderUnavailable."""
    if verifier.now() < signed_in.access_expires_at:
        return False
    async with signed_in.refresh_lock:
        if verifier.now() < signed_in.access_expires_at:  # another request renewed while we waited
            return False
        status, document = await token_request(
            settings,
            provider,
            {"grant_type": "refresh_token", "refresh_token": signed_in.refresh_token},
        )
        if status != 200:
            if document.get("error") == "invalid_grant":
                raise SessionEnded("refresh_refused")
            raise SessionEnded("refresh_failed")
        try:
            tokens = parse_token_set(document, previous_refresh_token=signed_in.refresh_token)
            access_claims = await verifier.verify_access_token(tokens.access_token)
            id_claims = None
            if tokens.id_token:
                id_claims = await verifier.verify_id_token(tokens.id_token, expected_nonce=None)
                nonce = id_claims.get("nonce")
                if nonce is not None and not (
                    isinstance(nonce, str) and hmac.compare_digest(nonce.encode(), signed_in.nonce.encode())
                ):
                    raise TokenRejected("renewal_nonce_mismatch")
                if id_claims.get("sub") != signed_in.subject or id_claims.get("sid") != signed_in.session_id:
                    raise TokenRejected("renewal_identity_changed")
            if access_claims.get("sub") != signed_in.subject:
                raise TokenRejected("renewal_identity_changed")
            if "sid" in access_claims and access_claims.get("sid") != signed_in.session_id:
                raise TokenRejected("renewal_identity_changed")
            if parse_organization(access_claims.get("organization")) != signed_in.organization:
                raise AccessDenied("renewal_organization_changed")
            roles = client_roles(access_claims, settings.client_id)
            if settings.required_role not in roles:
                raise AccessDenied("renewal_role_removed")
        except (TokenRejected, AccessDenied) as exc:
            raise SessionEnded(exc.reason) from None
        signed_in.access_token = tokens.access_token
        signed_in.refresh_token = tokens.refresh_token
        if tokens.id_token:
            signed_in.id_token = tokens.id_token
        signed_in.roles = roles
        signed_in.access_expires_at = float(access_claims["exp"])
        return True
