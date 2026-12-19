"""A fake Keycloak for the demo-application tests (no network: an httpx MockTransport).

Faithful to the Keycloak 26.8.1 behaviour MEASURED in Phases 4.0/4.1 (docs/phase-4-plan.md sections 14 and
21):
* the callback carries `code`, `state`, `session_state` and `iss`;
* the `organization` claim (default scope) is `{alias: {"id": uuid}}` in ID AND access tokens, and is ABSENT
  for a member of two organizations; a request that explicitly asks for an organization scope forces a new
  passkey ceremony (recorded here so tests can prove the applications never send one);
* while a browser holds a live SSO session, a new authorization request is answered silently (same `sid`);
* refresh tokens rotate; reusing a used refresh token makes Keycloak refuse EVERY refresh token of that client
  in that session (K22);
* the logout endpoint, called by a confidential client with its secret and a refresh token, ends the whole SSO
  session; ending a session notifies EVERY client of that session by back-channel - including the initiator;
* logout tokens: RS256, header `typ` `logout+jwt`, claims aud/events/exp/iat/iss/jti/sid/sub, no nonce.

Back-channel notifications are queued (`outbox`) and delivered by the test (`deliver_backchannel`), because
the in-process test clients cannot be re-entered while they are handling the request that caused the logout.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import httpx
import jwt

from tests.support.tokens import SigningKey, jwks_document, new_signing_key

ISSUER = "http://localhost:8080/realms/aht-realm-0123456789ab"
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
TOKEN_LIFETIME = 300


@dataclass
class FakeUser:
    username: str
    sub: str
    name: str
    organizations: dict[str, uuid.UUID]
    roles: dict[str, set[str]]
    enabled: bool = True


@dataclass
class SsoSession:
    sid: str
    user: FakeUser
    auth_time: int
    clients: set[str] = field(default_factory=set)
    active: bool = True


@dataclass
class CodeGrant:
    client_id: str
    redirect_uri: str
    sid: str
    nonce: str
    challenge: str
    created: float
    used: bool = False


@dataclass
class RefreshGrant:
    client_id: str
    sid: str
    nonce: str
    used: bool = False
    revoked: bool = False


@dataclass
class ClientRegistration:
    secret: str
    redirect_uri: str
    post_logout_redirect_uri: str


class FakeOidcProvider:
    def __init__(self, *, issuer: str = ISSUER, clock: Callable[[], float] = time.time) -> None:
        self.issuer = issuer
        self.clock = clock
        self.key: SigningKey = new_signing_key("fake-keycloak-sig")
        self.extra_keys: list[SigningKey] = []
        self.clients: dict[str, ClientRegistration] = {}
        self.users: dict[str, FakeUser] = {}
        self.browsers: dict[str, str] = {}  # browser id -> sid (Keycloak's SSO cookie)
        self.sessions: dict[str, SsoSession] = {}
        self.codes: dict[str, CodeGrant] = {}
        self.refresh: dict[str, RefreshGrant] = {}
        self.outbox: list[tuple[str, str]] = []  # (client_id, logout_token)
        self.interactive_logins = 0
        self.organization_scope_requested = 0
        self.requests: list[httpx.Request] = []
        self.down = False
        self.logout_endpoint_status: int | None = None  # force an answer from the logout endpoint
        self.tamper: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {}
        self.token_response_tamper: Callable[[dict[str, Any]], dict[str, Any]] | None = None
        self.discovery_tamper: Callable[[dict[str, Any]], dict[str, Any]] | None = None

    # ------------------------------------------------------------------ setup

    @property
    def base(self) -> str:
        return self.issuer + "/protocol/openid-connect"

    def register_client(self, client_id: str, secret: str, base_url: str) -> None:
        self.clients[client_id] = ClientRegistration(secret, base_url + "/callback", base_url + "/")

    def add_user(
        self, username: str, *, organizations: dict[str, uuid.UUID], roles: dict[str, set[str]], name: str = ""
    ) -> FakeUser:
        user = FakeUser(username, str(uuid.uuid4()), name or username.title(), dict(organizations),
                        {k: set(v) for k, v in roles.items()})
        self.users[username] = user
        return user

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    # ------------------------------------------------------------------ the browser's side

    def authorize(self, authorization_url: str, *, browser: str, user: str | None = None) -> str:
        """Simulate Keycloak's /auth page. Returns the redirect back to the application (callback URL)."""
        parts = urlsplit(authorization_url)
        assert f"{parts.scheme}://{parts.netloc}{parts.path}" == self.base + "/auth", authorization_url
        params = {k: v[0] for k, v in parse_qs(parts.query).items()}
        client = self.clients[params["client_id"]]
        assert params["redirect_uri"] == client.redirect_uri, "redirect URIs are exact"
        assert params["response_type"] == "code"
        assert params.get("code_challenge_method") == "S256" and params.get("code_challenge")
        scopes = params.get("scope", "").split()
        assert "openid" in scopes
        if any(s == "organization" or s.startswith("organization:") for s in scopes):
            self.organization_scope_requested += 1  # Keycloak would force a passkey ceremony (measured)
        sid = self.browsers.get(browser)
        session = self.sessions.get(sid) if sid else None
        if session is None or not session.active or not session.user.enabled:
            if user is None:
                raise LoginRequired("Keycloak would show the passkey sign-in page")
            account = self.users[user]
            if not account.enabled:
                raise LoginRequired("account disabled")
            self.interactive_logins += 1
            session = SsoSession(sid=str(uuid.uuid4()), user=account, auth_time=int(self.clock()))
            self.sessions[session.sid] = session
            self.browsers[browser] = session.sid
        session.clients.add(params["client_id"])
        code = secrets.token_urlsafe(24)
        self.codes[code] = CodeGrant(
            client_id=params["client_id"],
            redirect_uri=params["redirect_uri"],
            sid=session.sid,
            nonce=params.get("nonce", ""),
            challenge=params["code_challenge"],
            created=self.clock(),
        )
        query = urlencode({"state": params["state"], "session_state": session.sid, "iss": self.issuer,
                           "code": code})
        return f"{params['redirect_uri']}?{query}"

    def deny(self, authorization_url: str, error: str = "access_denied") -> str:
        params = {k: v[0] for k, v in parse_qs(urlsplit(authorization_url).query).items()}
        query = urlencode({"error": error, "error_description": "<script>alert(1)</script> denied",
                           "state": params["state"], "iss": self.issuer})
        return f"{params['redirect_uri']}?{query}"

    # ------------------------------------------------------------------ Keycloak's side

    def end_session(self, sid: str) -> None:
        session = self.sessions.get(sid)
        if session is None or not session.active:
            return
        session.active = False
        for browser in [b for b, s in self.browsers.items() if s == sid]:
            del self.browsers[browser]
        for client_id in sorted(session.clients):
            self.outbox.append((client_id, self.logout_token(client_id, sid, session.user.sub)))

    def admin_logout(self, username: str) -> None:
        for session in list(self.sessions.values()):
            if session.user.username == username:
                self.end_session(session.sid)

    def silently_end_session(self, sid: str) -> None:
        """A Keycloak-side end WITHOUT any back-channel delivery (e.g. the endpoint was down)."""
        self.sessions[sid].active = False
        for browser in [b for b, s in self.browsers.items() if s == sid]:
            del self.browsers[browser]

    def logout_token(self, client_id: str, sid: str, sub: str | None, /, **overrides: Any) -> str:
        now = int(self.clock())
        claims: dict[str, Any] = {
            "iat": now,
            "exp": now + TOKEN_LIFETIME,
            "jti": str(uuid.uuid4()),
            "iss": self.issuer,
            "aud": client_id,
            "sub": sub,
            "typ": "Logout",
            "sid": sid,
            "events": {BACKCHANNEL_EVENT: {}},
        }
        headers = {"typ": "logout+jwt"}
        key = overrides.pop("_key", self.key)
        headers.update(overrides.pop("_headers", {}))
        for name, value in overrides.items():
            if value is REMOVE:
                claims.pop(name, None)
            else:
                claims[name] = value
        if claims.get("sub") is None:
            claims.pop("sub", None)
        return jwt.encode(claims, key.private_key, algorithm="RS256", headers={"kid": key.kid, **headers})

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.down:
            raise httpx.ConnectError("Keycloak is down (simulated)", request=request)
        url = str(request.url).split("?", 1)[0]
        if request.method == "GET" and url == self.issuer + "/.well-known/openid-configuration":
            document = self.discovery()
            if self.discovery_tamper:
                document = self.discovery_tamper(document)
            return httpx.Response(200, json=document)
        if request.method == "GET" and url == self.base + "/certs":
            return httpx.Response(200, json=jwks_document(self.key, *self.extra_keys))
        if request.method == "POST" and url == self.base + "/token":
            return self._token(request)
        if request.method == "POST" and url == self.base + "/logout":
            return self._logout(request)
        return httpx.Response(404, json={"error": "not_found"})

    def discovery(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": self.base + "/auth",
            "token_endpoint": self.base + "/token",
            "end_session_endpoint": self.base + "/logout",
            "jwks_uri": self.base + "/certs",
            "code_challenge_methods_supported": ["plain", "S256"],
            "backchannel_logout_supported": True,
            "backchannel_logout_session_supported": True,
        }

    # ------------------------------------------------------------------ endpoints

    def _client(self, request: httpx.Request) -> str | None:
        header = request.headers.get("authorization", "")
        if not header.startswith("Basic "):
            return None
        try:
            raw = base64.b64decode(header[6:]).decode("ascii")
        except ValueError:
            return None
        client_id, _, secret = raw.partition(":")
        client_id, secret = unquote(client_id), unquote(secret)
        registration = self.clients.get(client_id)
        if registration is None or not secrets.compare_digest(registration.secret, secret):
            return None
        return client_id

    def _token(self, request: httpx.Request) -> httpx.Response:
        client_id = self._client(request)
        if client_id is None:
            return httpx.Response(401, json={"error": "invalid_client"})
        form = {k: v[0] for k, v in parse_qs(request.content.decode("ascii")).items()}
        grant = form.get("grant_type")
        if grant == "authorization_code":
            code = self.codes.get(form.get("code", ""))
            if code is None or code.used or code.client_id != client_id or self.clock() - code.created > 60:
                return httpx.Response(400, json={"error": "invalid_grant"})
            code.used = True  # single use, even when the rest fails
            if form.get("redirect_uri") != code.redirect_uri:
                return httpx.Response(400, json={"error": "invalid_grant"})
            verifier = form.get("code_verifier", "")
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            if not verifier or challenge != code.challenge:
                return httpx.Response(400, json={"error": "invalid_grant", "error_description": "PKCE"})
            session = self.sessions[code.sid]
            if not session.active:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return self._issue(client_id, session, code.nonce)
        if grant == "refresh_token":
            token = form.get("refresh_token", "")
            record = self.refresh.get(token)
            if record is None or record.client_id != client_id:
                return httpx.Response(400, json={"error": "invalid_grant"})
            session = self.sessions[record.sid]
            if record.used:  # reuse = theft: every refresh token of this client in the session dies (K22)
                for other in self.refresh.values():
                    if other.client_id == client_id and other.sid == record.sid:
                        other.revoked = True
                return httpx.Response(400, json={"error": "invalid_grant"})
            if record.revoked or not session.active or not session.user.enabled:
                return httpx.Response(400, json={"error": "invalid_grant"})
            record.used = True
            return self._issue(client_id, session, record.nonce)
        return httpx.Response(400, json={"error": "unsupported_grant_type"})

    def _logout(self, request: httpx.Request) -> httpx.Response:
        client_id = self._client(request)
        if client_id is None:
            return httpx.Response(401, json={"error": "invalid_client"})
        if self.logout_endpoint_status is not None:
            return httpx.Response(self.logout_endpoint_status, json={"error": "forced"})
        form = {k: v[0] for k, v in parse_qs(request.content.decode("ascii")).items()}
        record = self.refresh.get(form.get("refresh_token", ""))
        if record is None or record.client_id != client_id or record.revoked:
            return httpx.Response(400, json={"error": "invalid_grant"})
        session = self.sessions.get(record.sid)
        if session is None or not session.active:
            return httpx.Response(400, json={"error": "invalid_grant"})
        self.end_session(record.sid)
        return httpx.Response(204)

    def _issue(self, client_id: str, session: SsoSession, nonce: str) -> httpx.Response:
        now = int(self.clock())
        user = session.user
        organization = (
            {alias: {"id": str(org_id)} for alias, org_id in user.organizations.items()}
            if len(user.organizations) == 1
            else None  # Keycloak: no claim for zero or several memberships (measured)
        )
        id_claims: dict[str, Any] = {
            "iss": self.issuer, "aud": client_id, "azp": client_id, "typ": "ID", "sub": user.sub,
            "sid": session.sid, "iat": now, "exp": now + TOKEN_LIFETIME, "auth_time": session.auth_time,
            "nonce": nonce, "name": user.name, "preferred_username": user.username,
            "email": f"{user.username}@example.test",
        }
        roles = sorted(user.roles.get(client_id, set()))  # fullScopeAllowed=false: only this client's roles
        access_claims: dict[str, Any] = {
            "iss": self.issuer, "azp": client_id, "typ": "Bearer", "sub": user.sub, "sid": session.sid,
            "iat": now, "exp": now + TOKEN_LIFETIME, "scope": "openid profile email organization",
        }
        if roles:
            access_claims["aud"] = client_id
            access_claims["resource_access"] = {client_id: {"roles": roles}}
        if organization is not None:
            id_claims["organization"] = organization
            access_claims["organization"] = organization
        for kind, claims in (("id_token", id_claims), ("access_token", access_claims)):
            if kind in self.tamper:
                changed = self.tamper[kind](dict(claims))  # computed from a COPY before replacing
                claims.clear()
                claims.update(changed)
        refresh_token = secrets.token_urlsafe(32)
        self.refresh[refresh_token] = RefreshGrant(client_id=client_id, sid=session.sid, nonce=nonce)
        body: dict[str, Any] = {
            "access_token": self.sign(access_claims),
            "id_token": self.sign(id_claims),
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": TOKEN_LIFETIME,
            "refresh_expires_in": 1800,
            "session_state": session.sid,
            "scope": "openid profile email organization",
        }
        if self.token_response_tamper:
            body = self.token_response_tamper(body)
        return httpx.Response(200, json=body)

    def sign(self, claims: dict[str, Any], *, key: SigningKey | None = None, headers: dict | None = None,
             algorithm: str = "RS256") -> str:
        signer = key or self.key
        return jwt.encode(claims, signer.private_key, algorithm=algorithm,
                          headers={"kid": signer.kid, **(headers or {})})


class LoginRequired(Exception):
    """Keycloak would show its sign-in page (no live SSO session in this browser)."""


REMOVE = object()


def b64_json(value: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()
