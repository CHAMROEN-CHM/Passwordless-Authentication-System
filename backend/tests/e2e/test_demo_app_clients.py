"""Phase 4.1 with REAL passkeys: the demo clients `hr-app` / `finance-app` on a TEMPORARY realm of this module's own
(created and configured by the real setup script with --demo-apps behaviour, deleted afterwards even on failure;
the development and master realms are fingerprinted before and after and must be identical).

Two people: A (organization A, `user` role on hr-app) and B (organization B, `user` role on finance-app), each with a
passkey registered through Keycloak's own e-mailed set-up link. Small receivers on 127.0.0.1:8001 / 8002 stand in for
the two apps (callback and back-channel endpoint; no application code exists yet - Phase 4.2). Tokens are verified and
compared test-side only; nothing secret is printed.

T8 default organization scope + silent SSO; T4 PKCE at the code exchange; T9 organization isolation; T10 per-client
roles; T11 app tokens refused by the AccessHub API's own validator; T12 back-channel logout to both apps.
Multi-organization users (measured): with the default scope Keycloak issues NO organization claim for a member of
two organizations, so the API denies them (fail closed); see test_t9_a_user_in_two_organizations_...
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import hashlib
import secrets
import socket
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest

from app.auth.jwks import JwksCache, fetch_jwks
from app.auth.tokens import InvalidTokenError, TokenValidator, _parse_organization
from app.core.config import Settings
from tests.e2e.conftest import _create_organization, keycloak_person, send_setup_email
from tests.e2e.support import Persona
from tests.integration.test_keycloak_passkey_only import full_fingerprint, ks, temporary_realm
from tests.support.keycloak_mail import setup_link
from tests.support.keycloak_resources import KEYCLOAK, MasterAdmin, bootstrap_admin_api

pytestmark = pytest.mark.e2e

APPS = {
    "hr-app": {
        "port": 8001,
        "redirect": "http://localhost:8001/callback",
        "post_logout": "http://localhost:8001/",
    },
    "finance-app": {
        "port": 8002,
        "redirect": "http://localhost:8002/callback",
        "post_logout": "http://localhost:8002/",
    },
}
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"


class RedactedSecrets(dict):
    """The test's client secrets. Always prints as <redacted>: assertion messages show the repr of what they
    inspect (a failure once printed this module's namespace - pytest's truncation alone must not be the guard)."""

    def __repr__(self) -> str:
        return "<redacted>"


class Receiver:
    """Stands in for one app: records GETs (callback, post-logout landing) and POSTs (back-channel logout)."""

    def __init__(self, port: int) -> None:
        self.events: list[tuple[str, str, dict[str, list[str]], float]] = []
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parts = urlsplit(self.path)
                receiver.events.append(("GET", parts.path, parse_qs(parts.query), time.time()))
                self._ok()

            def do_POST(self) -> None:  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(
                    "utf-8", "replace"
                )
                receiver.events.append(("POST", urlsplit(self.path).path, parse_qs(body), time.time()))
                self._ok()

            def _ok(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def callback(self, state: str) -> dict[str, list[str]] | None:
        for method, path, query, _t in self.events:
            if method == "GET" and path == "/callback" and query.get("state") == [state]:
                return query
        return None

    def landed(self, since: float) -> bool:
        return any(m == "GET" and p == "/" and t >= since for m, p, _q, t in self.events)

    def logout_tokens(self, since: float) -> list[str]:
        return [q["logout_token"][0] for m, p, q, t in self.events
                if m == "POST" and p == "/backchannel-logout" and t >= since and "logout_token" in q]  # fmt: skip

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _port_free(port: int) -> bool:
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1", port)) != 0


@pytest.fixture(scope="module")
def receivers() -> Iterator[dict[str, Receiver]]:
    busy = [port for port in (8001, 8002) if not _port_free(port)]
    if busy:
        pytest.fail(f"127.0.0.1 ports {busy} are in use - the demo-client tests need them free")
    started = {client_id: Receiver(app["port"]) for client_id, app in APPS.items()}
    yield started
    for receiver in started.values():
        receiver.close()


@pytest.fixture(scope="module")
def demo(browser, mailpit, callbacks, receivers) -> Iterator[SimpleNamespace]:
    dev, master_realm = bootstrap_admin_api(), bootstrap_admin_api(realm="master")
    before = (full_fingerprint(dev), full_fingerprint(master_realm))
    people: list[Persona] = []
    with temporary_realm(MasterAdmin(), passkey_only=True) as target:
        api = target.api
        app_secrets = RedactedSecrets({client_id: secrets.token_urlsafe(32) for client_id in APPS})
        ks.run(api, ks.Plan(apply=True), target.secret, app_secrets=app_secrets)
        clients = {client_id: ks.find_client(api, client_id)["id"] for client_id in APPS}
        realm_ns = SimpleNamespace(api=api, name=target.name)
        orgs, users = {}, {}
        for label, role_client in (("A", "hr-app"), ("B", "finance-app")):
            alias, org_id = _create_organization(realm_ns, f"demo-{label.lower()}")
            orgs[label] = SimpleNamespace(alias=alias, id=str(org_id))
            person = keycloak_person(realm_ns, mailpit, org_id, f"demo-{label.lower()}")
            send_setup_email(realm_ns, person.keycloak_user_id)
            persona = Persona(browser, target.name, callbacks)
            people.append(persona)
            assert (
                persona.register_passkey(setup_link(mailpit.messages_to(person.email)[0]["Text"]))
                == "registered"
            )
            role = api.get(f"/clients/{clients[role_client]}/roles/user")
            api.request("POST", f"/users/{person.keycloak_user_id}/role-mappings/clients/{clients[role_client]}",
                        json=[role])  # fmt: skip
            users[label] = SimpleNamespace(id=str(person.keycloak_user_id), persona=persona)
        try:
            yield SimpleNamespace(name=target.name, api=api, secrets=app_secrets, orgs=orgs, users=users,
                                  receivers=receivers,
                                  jwks=httpx.get(oidc(target.name, "certs"), timeout=20, trust_env=False).json())  # fmt: skip
        finally:
            for persona in people:
                persona.close()
    assert (full_fingerprint(dev), full_fingerprint(master_realm)) == before, "a real realm was changed!"


def oidc(realm: str, endpoint: str) -> str:
    return f"{KEYCLOAK}/realms/{realm}/protocol/openid-connect/{endpoint}"


def verify(demo: SimpleNamespace, token: str, audience: str | None = None) -> tuple[dict, dict]:
    header = jwt.get_unverified_header(token)
    key = next(k for k in demo.jwks["keys"] if k["kid"] == header["kid"] and k.get("use") == "sig")
    claims = jwt.decode(token, jwt.PyJWK(key).key, algorithms=["RS256"], issuer=f"{KEYCLOAK}/realms/{demo.name}",
                        audience=audience, leeway=30, options={"verify_aud": audience is not None})  # fmt: skip
    return header, claims


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(
        b"="
    ).decode()


def get_code(
    demo: SimpleNamespace, person: Persona, client_id: str, challenge: str, scope: str = "openid"
) -> dict:
    """One authorization request from `person`'s browser; answers the passkey page if Keycloak shows it."""
    state, nonce = secrets.token_hex(16), secrets.token_urlsafe(32)
    params = {"client_id": client_id, "redirect_uri": APPS[client_id]["redirect"], "response_type": "code",
              "scope": scope, "state": state, "nonce": nonce, "code_challenge": challenge,
              "code_challenge_method": "S256"}  # fmt: skip
    person.page.goto(f"{oidc(demo.name, 'auth')}?{urlencode(params)}")
    prompted, deadline = False, time.monotonic() + 25
    while (query := demo.receivers[client_id].callback(state)) is None and time.monotonic() < deadline:
        on_passkey_page = False
        try:
            button = person.page.locator("#authenticateWebAuthnButton")
            on_passkey_page = person.page.url.startswith(KEYCLOAK) and button.count() > 0
        except Exception:  # noqa: BLE001 - the page is navigating: not (yet) the passkey page; look again
            on_passkey_page = False
        if on_passkey_page and not prompted:
            prompted = True
            button.click(timeout=15_000)
        person.page.wait_for_timeout(200)
    assert query is not None and "code" in query, "no authorization code arrived"
    return {"code": query["code"][0], "nonce": nonce, "prompted": prompted}


def exchange(demo: SimpleNamespace, client_id: str, code: str, verifier: str | None) -> httpx.Response:
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": APPS[client_id]["redirect"],
            "client_id": client_id, "client_secret": demo.secrets[client_id]}  # fmt: skip
    if verifier is not None:
        data["code_verifier"] = verifier
    return httpx.post(oidc(demo.name, "token"), data=data, timeout=20, trust_env=False)


def sign_in(demo: SimpleNamespace, person: Persona, client_id: str, scope: str = "openid") -> SimpleNamespace:
    verifier, challenge = pkce()
    got = get_code(demo, person, client_id, challenge, scope)
    answer = exchange(demo, client_id, got["code"], verifier)
    assert answer.status_code == 200, answer.status_code
    body = answer.json()
    _h, id_claims = verify(demo, body["id_token"], audience=client_id)
    assert id_claims["nonce"] == got["nonce"]
    _h, access = verify(demo, body["access_token"])
    return SimpleNamespace(prompted=got["prompted"], id=id_claims, access=access, tokens=body)


def fresh_session(demo: SimpleNamespace, label: str) -> Persona:
    user = demo.users[label]
    demo.api.request("POST", f"/users/{user.id}/logout")
    user.persona.context.clear_cookies()
    user.persona.page.goto("about:blank")
    return user.persona


def org_labels(demo: SimpleNamespace, claims: dict) -> dict[str, bool] | None:
    """{organization label: its id matches} - or None when there is no organization claim."""
    claim = claims.get("organization")
    if claim is None:
        return None
    by_alias = {org.alias: (label, org.id) for label, org in demo.orgs.items()}
    return {by_alias.get(alias, ("OTHER", None))[0]: details.get("id") == by_alias.get(alias, (None, None))[1]
            for alias, details in claim.items()}  # fmt: skip


# ------------------------------------------------------------------ T8, T4 (code exchange)


def test_t8_openid_only_brings_the_organization_claim_and_the_second_app_signs_in_silently(demo) -> None:
    person = fresh_session(demo, "A")
    hr = sign_in(demo, person, "hr-app")
    finance = sign_in(demo, person, "finance-app")

    assert hr.prompted is True and finance.prompted is False  # one passkey ceremony for both apps
    for result in (hr, finance):
        assert org_labels(demo, result.id) == {"A": True} and org_labels(demo, result.access) == {"A": True}
        assert "organization" in result.tokens["scope"].split()  # delivered by the DEFAULT scope
    assert finance.id["sid"] == hr.id["sid"] and finance.id["auth_time"] == hr.id["auth_time"]  # same session


def test_t4_the_code_exchange_needs_the_right_pkce_verifier(demo) -> None:
    person = fresh_session(demo, "A")
    sign_in(demo, person, "hr-app")  # the passkey once; the codes below come from the session
    for wrong in (None, secrets.token_urlsafe(48)):
        verifier, challenge = pkce()
        got = get_code(demo, person, "hr-app", challenge)
        refused = exchange(demo, "hr-app", got["code"], wrong)
        assert refused.status_code == 400 and refused.json()["error"] == "invalid_grant", wrong is None
    verifier, challenge = pkce()
    got = get_code(demo, person, "hr-app", challenge)
    assert exchange(demo, "hr-app", got["code"], verifier).status_code == 200  # control


# ------------------------------------------------------------------ T9 organization isolation (+ multi-organization)


def test_t9_nobody_obtains_another_organization(demo) -> None:
    b = sign_in(demo, fresh_session(demo, "B"), "finance-app")
    assert org_labels(demo, b.id) == {"B": True} and org_labels(demo, b.access) == {"B": True}

    a_asks_for_b = sign_in(
        demo, fresh_session(demo, "A"), "finance-app", f"openid organization:{demo.orgs['B'].alias}"
    )
    b_asks_for_a = sign_in(
        demo, fresh_session(demo, "B"), "hr-app", f"openid organization:{demo.orgs['A'].alias}"
    )
    for result in (a_asks_for_b, b_asks_for_a):
        assert (
            org_labels(demo, result.id) is None and org_labels(demo, result.access) is None
        )  # no claim at all
        assert not [s for s in result.tokens["scope"].split() if s.startswith("organization")]


def test_t9_a_user_in_two_organizations_gets_no_organization_claim_and_fails_closed(demo) -> None:
    """Multi-organization (future requirement). Measured on Keycloak 26.8.1 (4.1): with the DEFAULT `organization`
    scope, a member of TWO organizations gets NO organization claim at all (the scope is still granted) - Keycloak
    does not pick one. The API then denies the person (`organization_claim_missing`, principal step 4); and should a
    claim ever name two organizations, the API's parser refuses it too (`organization_count_invalid`)."""
    a = demo.users["A"]
    demo.api.request("POST", f"/organizations/{demo.orgs['B'].id}/members", json=a.id)
    try:
        both = sign_in(demo, fresh_session(demo, "A"), "hr-app")
        assert org_labels(demo, both.id) is None and org_labels(demo, both.access) is None
        assert "organization" in both.access["scope"].split()  # granted - yet no claim
        assert (
            _parse_organization(both.access.get("organization")) is None
        )  # -> the API denies: claim missing
        two = {org.alias: {"id": org.id} for org in demo.orgs.values()}  # a claim naming both organizations
        with pytest.raises(InvalidTokenError, match="organization_count_invalid"):
            _parse_organization(two)
    finally:
        demo.api.request("DELETE", f"/organizations/{demo.orgs['B'].id}/members/{a.id}")
    assert org_labels(demo, sign_in(demo, fresh_session(demo, "A"), "hr-app").access) == {"A": True}


# ------------------------------------------------------------------ T10 per-client roles


def app_roles(claims: dict) -> dict[str, list[str]]:
    access = claims.get("resource_access") or {}
    return {client: sorted(access[client].get("roles", [])) for client in APPS if client in access}


def test_t10_each_app_sees_only_its_own_role(demo) -> None:
    person = fresh_session(demo, "A")  # A: user on hr-app only
    assert app_roles(sign_in(demo, person, "hr-app").access) == {"hr-app": ["user"]}
    assert app_roles(sign_in(demo, person, "finance-app").access) == {}
    person = fresh_session(demo, "B")  # B: user on finance-app only
    assert app_roles(sign_in(demo, person, "finance-app").access) == {"finance-app": ["user"]}
    assert app_roles(sign_in(demo, person, "hr-app").access) == {}


# ------------------------------------------------------------------ T11 app tokens never reach the AccessHub API


def _validate(realm: str, token: str) -> str:
    """The API's OWN validator with the API's OWN audience and allowed clients - only the issuer and keys are the
    temporary realm's. Runs in a worker thread (the browser's event loop lives in this one)."""
    settings = Settings()

    async def check() -> str:
        async with httpx.AsyncClient(base_url=KEYCLOAK, trust_env=False, timeout=20) as client:
            validator = TokenValidator(
                jwks=JwksCache(lambda: fetch_jwks(client, f"/realms/{realm}/protocol/openid-connect/certs")),
                issuer=f"{KEYCLOAK}/realms/{realm}",
                audience=settings.api_audience,
                allowed_clients=settings.allowed_token_clients,
            )
            try:
                await validator.validate(token)
            except InvalidTokenError as error:
                return f"refused: {error.reason}"
            return "accepted"

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, check()).result(timeout=60)


def test_t11_hr_and_finance_tokens_are_refused_by_the_accesshub_api(demo) -> None:
    settings = Settings()
    assert settings.api_audience == "accesshub-api" and settings.allowed_token_clients == ["accesshub-portal"]
    person = fresh_session(demo, "A")
    portal = person.sign_in()  # the portal's own sign-in (it still requests the organization scope)
    assert portal is not None
    assert (
        _validate(demo.name, portal.access_token) == "accepted"
    )  # control: the validator works for this realm
    for client_id in APPS:
        result = _validate(demo.name, sign_in(demo, person, client_id).tokens["access_token"])
        assert result in {
            "refused: wrong_audience",
            "refused: missing_claim:aud",
            "refused: client_not_allowed",
        }


def test_t11b_an_app_token_cannot_be_exchanged_for_another_audience(demo) -> None:
    """Token exchange (RFC 8693) is pinned off for the demo clients: an HR token never becomes a Finance or API
    token, whatever audience is asked for."""
    hr = sign_in(demo, fresh_session(demo, "A"), "hr-app")
    for audience in ("finance-app", "accesshub-api", None):
        data = {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": hr.tokens["access_token"],
                "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "client_id": "hr-app", "client_secret": demo.secrets["hr-app"]}  # fmt: skip
        if audience:
            data["audience"] = audience
        refused = httpx.post(oidc(demo.name, "token"), data=data, timeout=20, trust_env=False)
        assert refused.status_code in (400, 401, 403), (audience, refused.status_code)
        assert "access_token" not in refused.json(), audience


# ------------------------------------------------------------------ T12 back-channel logout


def test_t12_logout_from_hr_notifies_both_apps_with_valid_logout_tokens(demo) -> None:
    person = fresh_session(demo, "A")
    hr = sign_in(demo, person, "hr-app")
    finance = sign_in(demo, person, "finance-app")
    since = time.time()
    person.page.goto(f"{oidc(demo.name, 'logout')}?" + urlencode({
        "id_token_hint": hr.tokens["id_token"], "client_id": "hr-app",
        "post_logout_redirect_uri": APPS["hr-app"]["post_logout"]}))  # fmt: skip
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not (
        demo.receivers["hr-app"].logout_tokens(since) and demo.receivers["finance-app"].logout_tokens(since)
    ):
        time.sleep(0.2)

    assert demo.receivers["hr-app"].landed(since)  # back on HR's exact post-logout address
    jtis = []
    for client_id, receiver in demo.receivers.items():
        (token,) = receiver.logout_tokens(since)  # exactly one notification per app
        header, claims = verify(demo, token, audience=client_id)  # signature, issuer, audience
        assert header["alg"] == "RS256" and header.get("typ") == "logout+jwt"
        assert BACKCHANNEL_EVENT in claims["events"]
        assert claims["sid"] == hr.id["sid"] == finance.id["sid"] and claims["sub"] == demo.users["A"].id
        assert "nonce" not in claims and abs(time.time() - claims["iat"]) < 60 and "exp" in claims
        jtis.append(claims["jti"])
    assert len(set(jtis)) == 2  # every notification has its own jti
    assert demo.api.get(f"/users/{demo.users['A'].id}/sessions") == []
    refreshed = httpx.post(oidc(demo.name, "token"), data={
        "grant_type": "refresh_token", "refresh_token": finance.tokens["refresh_token"], "client_id": "finance-app",
        "client_secret": demo.secrets["finance-app"]}, timeout=20, trust_env=False)  # fmt: skip
    assert refreshed.status_code == 400 and refreshed.json()["error"] == "invalid_grant"


def test_t12b_logout_ends_only_that_session_and_notifies_only_its_apps(demo, browser, callbacks) -> None:
    """Session-specific logout: the same person signed in in TWO browsers has two Keycloak sessions. Logging out of
    HR in the first ends only that session: HR gets one logout token (that session's sid); Finance - signed in only
    in the second browser - gets nothing and keeps working."""
    a = demo.users["A"]
    first = fresh_session(demo, "A")
    hr = sign_in(demo, first, "hr-app")  # session S1
    (credential,) = first.credentials()
    second = Persona(browser, demo.name, callbacks)
    second.import_credential(credential)  # the same passkey on a second device
    try:
        finance = sign_in(demo, second, "finance-app")  # session S2
        assert finance.prompted is True and finance.id["sid"] != hr.id["sid"]
        assert len(demo.api.get(f"/users/{a.id}/sessions")) == 2

        since = time.time()
        first.page.goto(f"{oidc(demo.name, 'logout')}?" + urlencode({
            "id_token_hint": hr.tokens["id_token"], "client_id": "hr-app",
            "post_logout_redirect_uri": APPS["hr-app"]["post_logout"]}))  # fmt: skip
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not demo.receivers["hr-app"].logout_tokens(since):
            time.sleep(0.2)
        time.sleep(3)  # give Keycloak time to (wrongly) notify Finance too

        (token,) = demo.receivers["hr-app"].logout_tokens(since)
        _header, claims = verify(demo, token, audience="hr-app")
        assert claims["sid"] == hr.id["sid"]  # exactly the session that signed out
        assert demo.receivers["finance-app"].logout_tokens(since) == []  # S2's app is not told anything
        remaining = demo.api.get(f"/users/{a.id}/sessions")
        assert [s["id"] for s in remaining] == [finance.id["sid"]]  # S2 is still there
        refreshed = httpx.post(oidc(demo.name, "token"), data={
            "grant_type": "refresh_token", "refresh_token": finance.tokens["refresh_token"],
            "client_id": "finance-app", "client_secret": demo.secrets["finance-app"]}, timeout=20, trust_env=False)  # fmt: skip
        assert refreshed.status_code == 200  # and keeps working
    finally:
        # The second device signed with a NEWER counter: give it back to the first browser, so later sign-ins there
        # are not refused for a counter that did not increase.
        (newest,) = second.credentials()
        first.cdp.send("WebAuthn.removeCredential",
                       {"authenticatorId": first.authenticator, "credentialId": credential["credentialId"]})  # fmt: skip
        first.import_credential(newest)
        second.close()
        demo.api.request("POST", f"/users/{a.id}/logout")
