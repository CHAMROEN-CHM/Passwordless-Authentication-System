"""Sign-in with Authorization Code + PKCE, server side (section 24.2, `flow.py`).

Start: `state` (32 random bytes), `nonce` (32 random bytes), PKCE verifier (64 random bytes) and its S256
challenge are stored in THIS browser's pre-login session (at most 5 open transactions, 10 minutes each). The
browser is sent to Keycloak with `scope=openid` only (P4-D1) and the exact registered redirect URI.

Finish: the `state` must name an open transaction of the SAME pre-login session (single use); a Keycloak
`error` becomes a fixed message (its text is never shown); the code is exchanged server to server with the
verifier and the client secret (`client_secret_basic`); both tokens are verified (tokens.py); the person needs
exactly one organization and this application's role; then a NEW session id is issued and the pre-login
session is discarded.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from demo_apps.oidc.config import RelyingPartySettings
from demo_apps.oidc.csrf import new_csrf_token
from demo_apps.oidc.provider import MAX_TOKEN_RESPONSE_BYTES, Provider, ProviderUnavailable, read_json_object
from demo_apps.oidc.sessions import BrowserSession, SessionStore, SignedIn, Transaction
from demo_apps.oidc.tokens import Identity, TokenRejected, TokenVerifier

SCOPE = "openid"  # P4-D1: never an `organization` scope (it would bring the passkey prompt back every time)
MAX_STATE_LENGTH = 512
MAX_CODE_LENGTH = 4096
MAX_RETURN_PATH_LENGTH = 200


class SignInFailed(Exception):
    """The sign-in cannot be completed. `reason` is for server logs; the page shows a fixed message."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class TokenSet:
    id_token: str
    access_token: str
    refresh_token: str


def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def client_auth_header(client_id: str, secret: str) -> str:
    """RFC 6749 section 2.3.1: both parts form-encoded before Base64."""
    raw = f"{quote(client_id, safe='')}:{quote(secret, safe='')}".encode("ascii")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def safe_return_path(value: str | None) -> str:
    """Only a plain local path is ever used as a post-sign-in destination (no open redirect)."""
    if (
        not value
        or len(value) > MAX_RETURN_PATH_LENGTH
        or not value.startswith("/")
        or value.startswith("//")
        or "\\" in value
        or any(ord(c) < 33 or ord(c) == 127 for c in value)
        or "://" in value
    ):
        return "/"
    return value


async def token_request(
    settings: RelyingPartySettings, provider: Provider, form: dict[str, str]
) -> tuple[int, dict[str, Any]]:
    """POST to Keycloak's token endpoint with the client secret. Returns (status, JSON object)."""
    metadata = await provider.metadata()
    try:
        response = await provider.http.post(
            metadata.token_endpoint,
            data=form,
            headers={
                "Authorization": client_auth_header(
                    settings.client_id, settings.client_secret.get_secret_value()
                ),
                "Accept": "application/json",
            },
        )
    except httpx.HTTPError:
        raise ProviderUnavailable("token_endpoint_unreachable") from None
    if response.status_code >= 500:
        raise ProviderUnavailable("token_endpoint_status")
    document = read_json_object(response, limit=MAX_TOKEN_RESPONSE_BYTES, reason="token_response")
    return response.status_code, document


def parse_token_set(document: dict[str, Any], *, previous_refresh_token: str | None = None) -> TokenSet:
    token_type = document.get("token_type")
    if not isinstance(token_type, str) or token_type.lower() != "bearer":
        raise TokenRejected("token_response_wrong_type")
    id_token, access_token = document.get("id_token"), document.get("access_token")
    refresh_token = document.get("refresh_token", previous_refresh_token)
    if not isinstance(access_token, str) or not isinstance(refresh_token, str) or not refresh_token:
        raise TokenRejected("token_response_incomplete")
    if previous_refresh_token is None and not isinstance(id_token, str):
        raise TokenRejected("token_response_incomplete")
    return TokenSet(
        id_token=id_token if isinstance(id_token, str) else "",
        access_token=access_token,
        refresh_token=refresh_token,
    )


class SignInFlow:
    def __init__(
        self, settings: RelyingPartySettings, provider: Provider, verifier: TokenVerifier, store: SessionStore
    ) -> None:
        self._settings = settings
        self._provider = provider
        self._verifier = verifier
        self._store = store

    async def begin(self, pre_login: BrowserSession, return_to: str | None) -> str:
        metadata = await self._provider.metadata()
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        self._store.add_transaction(
            pre_login,
            state,
            Transaction(
                nonce=nonce,
                code_verifier=verifier,
                created_at=self._verifier.now(),
                return_to=safe_return_path(return_to),
            ),
        )
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self._settings.client_id,
                "redirect_uri": self._settings.redirect_uri,
                "scope": SCOPE,
                "state": state,
                "nonce": nonce,
                "code_challenge": pkce_challenge(verifier),
                "code_challenge_method": "S256",
            }
        )
        return f"{metadata.authorization_endpoint}?{query}"

    async def finish(
        self, pre_login: BrowserSession, params: dict[str, list[str]]
    ) -> tuple[Identity, SignedIn, Transaction]:
        state = _one(params, "state", MAX_STATE_LENGTH)
        if state is None:
            raise SignInFailed("state_missing")
        transaction = self._store.take_transaction(pre_login, state)  # single use, this browser only
        if transaction is None:
            raise SignInFailed("state_unknown")
        if "iss" in params and params["iss"] != [self._settings.issuer]:
            raise SignInFailed("issuer_mismatch")  # RFC 9207 mix-up defence (Keycloak sends `iss`)
        if "error" in params:
            raise SignInFailed("keycloak_error")  # its error/error_description are never shown or logged
        code = _one(params, "code", MAX_CODE_LENGTH)
        if code is None:
            raise SignInFailed("code_missing")
        status, document = await token_request(
            self._settings,
            self._provider,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self._settings.redirect_uri,
                "code_verifier": transaction.code_verifier,
            },
        )
        if status != 200:
            raise SignInFailed("code_exchange_refused")
        tokens = parse_token_set(document)
        id_claims = await self._verifier.verify_id_token(tokens.id_token, expected_nonce=transaction.nonce)
        access_claims = await self._verifier.verify_access_token(tokens.access_token)
        identity = self._verifier.identity(
            id_claims, access_claims, required_role=self._settings.required_role
        )
        signed_in = SignedIn(
            subject=identity.subject,
            session_id=identity.session_id,
            organization=identity.organization,
            roles=identity.roles,
            name=identity.name,
            auth_time=identity.auth_time,
            access_expires_at=float(access_claims["exp"]),
            csrf_token=new_csrf_token(),
            nonce=transaction.nonce,
            id_token=tokens.id_token,
            access_token=tokens.access_token,
            refresh_token=tokens.refresh_token,
        )
        return identity, signed_in, transaction


def _one(params: dict[str, list[str]], name: str, limit: int) -> str | None:
    values = params.get(name)
    if not values or len(values) != 1 or not values[0] or len(values[0]) > limit:
        return None
    return values[0]
