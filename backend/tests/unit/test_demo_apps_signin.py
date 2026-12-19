"""Sign-in through the real HR / Finance applications against the fake Keycloak (Phase 4.2/4.3).

Covers: the authorization request (PKCE S256, scope=openid ONLY, exact redirect URI, fresh state/nonce), state
binding and single use, Keycloak errors, PKCE enforcement, session fixation, organization and role rules, safe
return paths, security headers and cookies, and provider failures.
"""

from __future__ import annotations

import base64
import hashlib
import re
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.support.demo_apps import ACME, BETA, add_people, build_world
from tests.support.fake_oidc import LoginRequired


@pytest.fixture
def world():
    yield from build_world()


@pytest.fixture
def people(world):
    return add_people(world)


def query(url: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(url).query)


def last_reason(app) -> str | None:
    """The reason code of the application's most recent audit event (proves WHY something was refused)."""
    return app.rp.audit.recent[-1].get("reason")


# --------------------------------------------------------------------------- the authorization request


def test_login_sends_the_browser_to_keycloak_with_exact_parameters(world) -> None:
    browser = world.browser()
    location = browser.start_sign_in(world.hr)
    parts = urlsplit(location)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == world.provider.base + "/auth"
    params = query(location)
    assert params["response_type"] == ["code"]
    assert params["client_id"] == ["hr-app"]
    assert params["redirect_uri"] == ["http://localhost:8001/callback"]
    assert params["scope"] == ["openid"], "P4-D1: never an organization scope"
    assert params["code_challenge_method"] == ["S256"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", params["code_challenge"][0])
    assert len(params["state"][0]) >= 43 and len(params["nonce"][0]) >= 43
    assert "prompt" not in params and "id_token_hint" not in params


def test_finance_uses_its_own_client_and_redirect_uri(world) -> None:
    params = query(world.browser().start_sign_in(world.finance))
    assert params["client_id"] == ["finance-app"]
    assert params["redirect_uri"] == ["http://localhost:8002/callback"]
    assert params["scope"] == ["openid"]


def test_every_sign_in_attempt_has_fresh_state_nonce_and_challenge(world) -> None:
    browser = world.browser()
    first, second = query(browser.start_sign_in(world.hr)), query(browser.start_sign_in(world.hr))
    for name in ("state", "nonce", "code_challenge"):
        assert first[name] != second[name]


def test_the_pre_login_cookie_is_httponly_lax_host_only(world) -> None:
    response = world.browser().get(world.hr, "/login")
    cookie = response.headers["set-cookie"]
    assert cookie.startswith("hr_session=")
    assert "HttpOnly" in cookie and "SameSite=lax" in cookie and "Path=/" in cookie
    assert "Domain=" not in cookie and "Max-Age" not in cookie and "expires" not in cookie.lower()
    assert "Secure" not in cookie  # http://localhost in development; https is required in production (config)


def test_the_application_never_requests_an_organization_scope(world, people) -> None:
    world.browser().sign_in(world.hr, "alice")
    assert world.provider.organization_scope_requested == 0


# --------------------------------------------------------------------------- a successful sign-in


def test_successful_sign_in(world, people) -> None:
    browser = world.browser()
    response = browser.sign_in(world.hr, "alice")
    assert response.status_code == 303 and response.headers["location"] == "/"
    assert response.headers["cache-control"] == "no-store"  # the callback answer (with the code) is never cached
    home = browser.get(world.hr, "/")
    assert home.status_code == 200
    assert "Alice" in home.text and "acme" in home.text and "Employee directory" in home.text
    signed_in = browser.signed_in_session(world.hr)
    assert signed_in.subject == people["alice"].sub and signed_in.organization.id == ACME[1]


def test_the_browser_never_receives_a_token(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    signed_in = browser.signed_in_session(world.hr)
    secrets_ = [signed_in.id_token, signed_in.access_token, signed_in.refresh_token]
    pages = [browser.get(world.hr, p).text for p in ("/", "/employees")]
    cookie_values = [c.value for c in browser.cookies.jar]
    for secret in secrets_:
        assert all(secret not in page for page in pages)
        assert all(secret not in value for value in cookie_values)
        assert secret.split(".")[0] not in "".join(cookie_values)
    assert "eyJ" not in "".join(cookie_values)


def test_the_token_request_carries_the_pkce_verifier_and_the_client_secret(world, people) -> None:
    browser = world.browser()
    challenge = query(browser.start_sign_in(world.hr))["code_challenge"][0]
    world.provider.requests.clear()
    browser.sign_in(world.hr, "alice")
    token_requests = [r for r in world.provider.requests if r.url.path.endswith("/token")]
    assert len(token_requests) == 1
    form = parse_qs(token_requests[0].content.decode())
    assert form["grant_type"] == ["authorization_code"] and form["redirect_uri"] == ["http://localhost:8001/callback"]
    verifier = form["code_verifier"][0]
    assert 43 <= len(verifier) <= 128
    assert token_requests[0].headers["authorization"].startswith("Basic ")
    assert "client_secret" not in form  # client_secret_basic, never in the body
    assert challenge  # (the first attempt's transaction stays open and unused)


def test_return_path_after_sign_in(world, people) -> None:
    response = world.browser().sign_in(world.hr, "alice", next_path="/employees")
    assert response.headers["location"] == "/employees"


@pytest.mark.parametrize(
    "next_path", ["//evil.example/x", "https://evil.example/", "/\\evil.example", "/%0d%0aSet-Cookie:x=1", "x"]
)
def test_unsafe_return_paths_fall_back_to_home(world, people, next_path) -> None:
    from urllib.parse import quote

    response = world.browser().sign_in(world.hr, "alice", next_path=quote(next_path, safe=""))
    assert response.headers["location"] in {"/", "/%0d%0aSet-Cookie:x=1"}
    assert "evil.example" not in response.headers["location"]


def test_a_protected_page_sends_an_anonymous_visitor_to_sign_in(world) -> None:
    response = world.browser().get(world.hr, "/employees")
    assert response.status_code == 303
    assert response.headers["location"] == "/login?next=%2Femployees"


# --------------------------------------------------------------------------- session fixation


def test_signing_in_issues_a_new_session_id_and_discards_the_pre_login_one(world, people) -> None:
    browser = world.browser()
    authorization_url = browser.start_sign_in(world.hr)
    pre_login_value = browser.session_value(world.hr)
    callback = world.provider.authorize(authorization_url, browser=browser.id, user="alice")
    browser.follow_callback(world.hr, callback)
    signed_in_value = browser.session_value(world.hr)
    assert signed_in_value and signed_in_value != pre_login_value
    assert world.hr.rp.store.lookup(pre_login_value).session is None  # the old id is dead


def test_a_planted_session_id_is_never_adopted(world, people) -> None:
    browser = world.browser()
    browser.cookies.set("hr_session", "attacker-chosen-value", domain="localhost.local", path="/")
    browser.start_sign_in(world.hr)
    issued = browser.session_value(world.hr)
    assert issued != "attacker-chosen-value"
    assert world.hr.rp.store.lookup("attacker-chosen-value").session is None


def test_an_attacker_who_knows_the_pre_login_id_cannot_ride_the_victims_sign_in(world, people) -> None:
    """The attacker plants THEIR pre-login id in the victim's browser; after the victim signs in, the
    attacker's copy of that id is worthless because sign-in rotates the id."""
    attacker = world.browser("attacker")
    attacker.start_sign_in(world.hr)
    planted = attacker.session_value(world.hr)
    victim = world.browser("victim")
    victim.cookies.set("hr_session", planted, domain="localhost.local", path="/")
    victim.sign_in(world.hr, "alice")
    assert victim.session_value(world.hr) != planted
    assert world.hr.rp.store.lookup(planted).session is None
    assert attacker.get(world.hr, "/employees").status_code == 303  # the attacker is not signed in


# --------------------------------------------------------------------------- state: binding and single use


def test_callback_without_any_session_is_refused(world, people) -> None:
    browser = world.browser()
    authorization_url = browser.start_sign_in(world.hr)
    callback = world.provider.authorize(authorization_url, browser=browser.id, user="alice")
    stranger = world.browser("stranger")
    response = stranger.follow_callback(world.hr, callback)
    assert response.status_code == 400 and "could not be completed" in response.text
    assert stranger.session_value(world.hr) is None


def test_a_callback_replayed_in_another_browser_is_refused(world, people) -> None:
    victim, attacker = world.browser("victim"), world.browser("attacker")
    attacker.start_sign_in(world.hr)  # the attacker has their own pre-login session
    authorization_url = victim.start_sign_in(world.hr)
    callback = world.provider.authorize(authorization_url, browser=victim.id, user="alice")
    response = attacker.follow_callback(world.hr, callback)  # state belongs to the victim's session
    assert response.status_code == 400
    assert attacker.signed_in_session(world.hr) is None


def test_state_is_single_use(world, people) -> None:
    browser = world.browser()
    authorization_url = browser.start_sign_in(world.hr)
    callback = world.provider.authorize(authorization_url, browser=browser.id, user="alice")
    pre_login = browser.session_value(world.hr)
    assert browser.follow_callback(world.hr, callback).status_code == 303
    browser.cookies.set("hr_session", pre_login, domain="localhost.local", path="/")  # back to the old cookie
    assert browser.follow_callback(world.hr, callback).status_code == 400


@pytest.mark.parametrize("tamper", ["drop", "unknown", "double"])
def test_missing_unknown_or_repeated_state_is_refused(world, people, tamper) -> None:
    browser = world.browser()
    authorization_url = browser.start_sign_in(world.hr)
    callback = world.provider.authorize(authorization_url, browser=browser.id, user="alice")
    parts = urlsplit(callback)
    params = parse_qs(parts.query)
    state = params.pop("state")[0]
    if tamper == "unknown":
        params["state"] = ["x" + state[1:]]
    elif tamper == "double":
        params["state"] = [state, state]
    from urllib.parse import urlencode

    response = browser.get(world.hr, "/callback?" + urlencode(params, doseq=True))
    assert response.status_code == 400
    assert browser.signed_in_session(world.hr) is None


def test_an_expired_sign_in_transaction_is_refused(world, people) -> None:
    browser = world.browser()
    authorization_url = browser.start_sign_in(world.hr)
    callback = world.provider.authorize(authorization_url, browser=browser.id, user="alice")
    world.clock.advance(9 * 60)  # inside the 10-minute pre-login lifetime ...
    world.provider.codes[parse_qs(urlsplit(callback).query)["code"][0]].created = world.clock.now
    world.clock.advance(2 * 60)  # ... and now beyond it
    assert browser.follow_callback(world.hr, callback).status_code == 400


def test_at_most_five_sign_in_attempts_stay_open(world, people) -> None:
    browser = world.browser()
    urls = [browser.start_sign_in(world.hr) for _ in range(6)]
    oldest = world.provider.authorize(urls[0], browser=browser.id, user="alice")
    assert browser.follow_callback(world.hr, oldest).status_code == 400
    newest = world.provider.authorize(urls[-1], browser=browser.id)
    assert browser.follow_callback(world.hr, newest).status_code == 303


# --------------------------------------------------------------------------- Keycloak errors and PKCE


def test_a_keycloak_error_shows_a_fixed_message_and_consumes_the_state(world, people) -> None:
    browser = world.browser()
    authorization_url = browser.start_sign_in(world.hr)
    response = browser.follow_callback(world.hr, world.provider.deny(authorization_url))
    assert response.status_code == 400
    assert "<script>" not in response.text and "denied" not in response.text  # Keycloak's text never shown
    assert "could not be completed" in response.text
    # the same state cannot be used afterwards
    callback = world.provider.authorize(authorization_url, browser=browser.id, user="alice")
    assert browser.follow_callback(world.hr, callback).status_code == 400


def test_a_missing_code_is_refused(world, people) -> None:
    browser = world.browser()
    state = query(browser.start_sign_in(world.hr))["state"][0]
    assert browser.get(world.hr, f"/callback?state={state}").status_code == 400


def test_an_injected_code_fails_pkce(world, people) -> None:
    """Code injection: the attacker's code (issued for the attacker's PKCE challenge) is pasted into the
    victim's callback together with the victim's valid state. The victim's verifier does not match -> refused."""
    attacker, victim = world.browser("attacker"), world.browser("victim")
    attacker_callback = world.provider.authorize(attacker.start_sign_in(world.hr), browser=attacker.id, user="bob")
    attacker_code = query(attacker_callback)["code"][0]
    victim_state = query(victim.start_sign_in(world.hr))["state"][0]
    response = victim.get(world.hr, f"/callback?state={victim_state}&code={attacker_code}")
    assert response.status_code == 400
    assert victim.signed_in_session(world.hr) is None
    assert last_reason(world.hr) == "code_exchange_refused"


def test_a_code_for_another_application_is_refused(world, people) -> None:
    browser = world.browser()
    finance_callback = world.provider.authorize(browser.start_sign_in(world.finance), browser=browser.id,
                                                user="alice")
    code = query(finance_callback)["code"][0]
    hr_state = query(browser.start_sign_in(world.hr))["state"][0]
    assert browser.get(world.hr, f"/callback?state={hr_state}&code={code}").status_code == 400
    assert browser.signed_in_session(world.hr) is None


# --------------------------------------------------------------------------- token checks wired into the flow


@pytest.mark.parametrize(
    ("kind", "change", "reason"),
    [
        ("id_token", {"nonce": "attacker-nonce"}, "nonce_mismatch"),
        ("id_token", {"aud": "finance-app"}, "wrong_audience"),
        ("id_token", {"azp": "finance-app"}, "wrong_authorized_party"),
        ("id_token", {"iss": "http://localhost:8080/realms/accesshub"}, "wrong_issuer"),
        ("id_token", {"typ": "Bearer"}, "wrong_token_type"),
        ("access_token", {"azp": "finance-app"}, "wrong_authorized_party"),
        ("access_token", {"typ": "ID"}, "wrong_token_type"),
        ("access_token", {"sub": str(uuid.uuid4())}, "subject_mismatch"),
        ("access_token", {"sid": "another-keycloak-session"}, "session_mismatch"),
    ],
)
def test_tampered_tokens_create_no_session(world, people, kind, change, reason) -> None:
    world.provider.tamper[kind] = lambda claims: {**claims, **change}
    browser = world.browser()
    response = browser.sign_in(world.hr, "alice")
    assert response.status_code == 400
    assert browser.signed_in_session(world.hr) is None
    assert last_reason(world.hr) == reason


def test_a_token_signed_by_an_unknown_key_creates_no_session(world, people) -> None:
    from tests.support.tokens import new_signing_key

    rogue = new_signing_key("fake-keycloak-sig")  # same kid, different key
    original = world.provider.sign
    world.provider.sign = lambda claims, **kw: original(claims, key=rogue)
    response = world.browser().sign_in(world.hr, "alice")
    assert response.status_code == 400
    assert last_reason(world.hr) == "bad_signature"


def test_a_token_response_that_is_not_bearer_is_refused(world, people) -> None:
    world.provider.token_response_tamper = lambda body: {**body, "token_type": "DPoP"}
    assert world.browser().sign_in(world.hr, "alice").status_code == 400
    assert last_reason(world.hr) == "token_response_wrong_type"


def test_a_token_response_without_refresh_token_is_refused(world, people) -> None:
    world.provider.token_response_tamper = lambda body: {k: v for k, v in body.items() if k != "refresh_token"}
    assert world.browser().sign_in(world.hr, "alice").status_code == 400
    assert last_reason(world.hr) == "token_response_incomplete"


# --------------------------------------------------------------------------- organization and role


@pytest.mark.parametrize(
    ("user", "app_name"),
    [
        ("nobody", "hr"),  # no organization -> no claim
        ("dual", "hr"),  # two organizations -> Keycloak issues NO claim (measured) -> refused
        ("dual", "finance"),
        ("norole", "hr"),
        ("norole", "finance"),
        ("hana", "finance"),  # HR role only
        ("fred", "hr"),  # Finance role only
    ],
)
def test_access_is_denied_without_one_organization_and_the_application_role(world, people, user, app_name) -> None:
    app = getattr(world, app_name)
    browser = world.browser()
    response = browser.sign_in(app, user)
    assert response.status_code == 403
    assert "does not have access" in response.text
    assert browser.signed_in_session(app) is None
    assert browser.session_value(app) is None  # the pre-login cookie is cleared too
    assert ("access", "denied") in app.rp.audit.actions()


def test_a_two_entry_organization_claim_is_refused(world, people) -> None:
    two = {"acme": {"id": str(ACME[1])}, "beta-corp": {"id": str(BETA[1])}}
    world.provider.tamper["id_token"] = lambda c: {**c, "organization": two}
    world.provider.tamper["access_token"] = lambda c: {**c, "organization": two}
    assert world.browser().sign_in(world.hr, "alice").status_code == 403


def test_organizations_must_agree_between_the_two_tokens(world, people) -> None:
    world.provider.tamper["access_token"] = lambda c: {**c, "organization": {"beta-corp": {"id": str(BETA[1])}}}
    assert world.browser().sign_in(world.hr, "alice").status_code == 400
    assert last_reason(world.hr) == "organization_mismatch"


def test_a_role_of_another_application_does_not_count(world, people) -> None:
    world.provider.tamper["access_token"] = lambda c: {
        **c, "resource_access": {"finance-app": {"roles": ["user"]}, "account": {"roles": ["user"]}}
    }
    assert world.browser().sign_in(world.hr, "alice").status_code == 403


# --------------------------------------------------------------------------- provider failures


def test_keycloak_unreachable_gives_a_fixed_503(world) -> None:
    world.provider.down = True
    response = world.browser().get(world.hr, "/login")
    assert response.status_code == 503 and "cannot be reached" in response.text


def test_a_discovery_document_for_another_issuer_is_refused(world) -> None:
    world.provider.discovery_tamper = lambda d: {**d, "issuer": "http://localhost:8080/realms/accesshub"}
    assert world.browser().get(world.hr, "/login").status_code == 503


@pytest.mark.parametrize("endpoint", ["authorization_endpoint", "token_endpoint", "end_session_endpoint", "jwks_uri"])
def test_discovery_endpoints_outside_the_issuer_are_refused(world, endpoint) -> None:
    world.provider.discovery_tamper = lambda d: {**d, endpoint: "http://evil.example/steal"}
    assert world.browser().get(world.hr, "/login").status_code == 503


def test_discovery_without_s256_is_refused(world) -> None:
    world.provider.discovery_tamper = lambda d: {**d, "code_challenge_methods_supported": ["plain"]}
    assert world.browser().get(world.hr, "/login").status_code == 503


def test_keycloak_down_during_the_code_exchange(world, people) -> None:
    browser = world.browser()
    callback = world.provider.authorize(browser.start_sign_in(world.hr), browser=browser.id, user="alice")
    world.provider.down = True
    response = browser.follow_callback(world.hr, callback)
    assert response.status_code == 503 and browser.signed_in_session(world.hr) is None


def test_a_wrong_client_secret_never_signs_anyone_in(world, people) -> None:
    world.provider.clients["hr-app"].secret = "a-different-secret-" + "x" * 30
    assert world.browser().sign_in(world.hr, "alice").status_code == 400
    assert last_reason(world.hr) == "code_exchange_refused"


def test_keycloak_requires_a_passkey_without_an_sso_session(world, people) -> None:
    browser = world.browser()
    with pytest.raises(LoginRequired):
        world.provider.authorize(browser.start_sign_in(world.hr), browser=browser.id)


# --------------------------------------------------------------------------- headers


@pytest.mark.parametrize("path", ["/", "/login", "/signed-out", "/health", "/callback"])
def test_security_headers_on_every_answer(world, path) -> None:
    response = world.browser().get(world.hr, path)
    csp = response.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "script-src" not in csp
    assert "form-action 'self' http://localhost:8080" in csp
    # "same-origin", never "no-referrer": under "no-referrer" browsers send `Origin: null` on form POSTs and the
    # sign-out's same-origin check refuses the real browser (found by the live suite, 2026-12-06). No Referer
    # ever goes to another site either way.
    assert response.headers["referrer-policy"] == "same-origin"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"


def test_unknown_host_headers_are_refused(world) -> None:
    response = world.hr.client.get("/", headers={"host": "attacker.example"})
    assert response.status_code == 400  # DNS-rebinding defence


def test_no_api_documentation_is_exposed(world) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert world.browser().get(world.hr, path).status_code == 404


def test_pkce_challenge_matches_the_verifier_the_server_kept(world, people) -> None:
    browser = world.browser()
    challenge = query(browser.start_sign_in(world.hr))["code_challenge"][0]
    session = world.hr.rp.store.lookup(browser.session_value(world.hr)).session
    (transaction,) = session.transactions.values()
    digest = hashlib.sha256(transaction.code_verifier.encode()).digest()
    assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == challenge


# --------------------------------------------------------------------------- independent review (2026-12-06)


@pytest.mark.parametrize("escape", ["/../other-realm/protocol/openid-connect/x", "/./protocol/x",
                                    "/%2e%2e/other-realm/x", "/protocol/%2E%2E/x"])
@pytest.mark.parametrize("endpoint", ["authorization_endpoint", "token_endpoint", "end_session_endpoint", "jwks_uri"])
def test_discovery_endpoints_cannot_escape_the_realm_with_dot_segments(world, endpoint, escape) -> None:
    """Review I1: `<issuer>/../other-realm/...` starts with the issuer, but httpx normalises it into ANOTHER realm
    (the client secret and codes would go there)."""
    world.provider.discovery_tamper = lambda d: {**d, endpoint: world.provider.issuer + escape}
    assert world.browser().get(world.hr, "/login").status_code == 503
    assert last_reason(world.hr) == f"discovery_{endpoint}_unusable"


def test_a_callback_naming_another_issuer_is_refused_and_consumes_the_state(world, people) -> None:
    """RFC 9207 (mix-up defence): Keycloak names itself in the callback's `iss`; another value is refused."""
    browser = world.browser()
    authorization_url = browser.start_sign_in(world.hr)
    callback = world.provider.authorize(authorization_url, browser=browser.id, user="alice")
    assert query(callback)["iss"] == [world.provider.issuer]  # the fake sends it, like Keycloak 26
    forged = callback.replace("iss=", "iss=x", 1)
    response = browser.follow_callback(world.hr, forged)
    assert response.status_code == 400 and last_reason(world.hr) == "issuer_mismatch"
    assert browser.follow_callback(world.hr, callback).status_code == 400  # the state was used up


def test_a_callback_without_iss_is_still_accepted(world, people) -> None:
    """`iss` is optional in RFC 9207; the token's own `iss` is always checked."""
    browser = world.browser()
    authorization_url = browser.start_sign_in(world.hr)
    callback = world.provider.authorize(authorization_url, browser=browser.id, user="alice")
    parts = urlsplit(callback)
    kept = "&".join(p for p in parts.query.split("&") if not p.startswith("iss="))
    assert browser.follow_callback(world.hr, f"{parts.scheme}://{parts.netloc}{parts.path}?{kept}").status_code == 303


def test_an_unexpected_error_answers_a_fixed_500_with_every_security_header(world) -> None:
    """Review F3 (second half): Starlette's own error page sits outside the security-headers middleware."""

    async def boom() -> None:
        raise RuntimeError("internal detail that must not reach the browser")

    world.hr.client.app.add_api_route("/boom", boom)
    response = world.browser().get(world.hr, "/boom")
    assert response.status_code == 500 and response.text == "Something went wrong."
    assert "internal detail" not in response.text
    assert response.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"


def test_hsts_is_sent_only_when_the_application_runs_on_https() -> None:
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from demo_apps.oidc.pages import SecurityHeaders

    def make(hsts: bool) -> TestClient:
        inner = Starlette(routes=[Route("/", lambda request: PlainTextResponse("ok"))])
        return TestClient(SecurityHeaders(inner, keycloak_origin="https://id.example.com", hsts=hsts))

    assert make(True).get("/").headers["strict-transport-security"] == "max-age=31536000"
    assert "strict-transport-security" not in make(False).get("/").headers


def test_the_development_apps_send_no_hsts(world) -> None:
    assert "strict-transport-security" not in world.browser().get(world.hr, "/health").headers
