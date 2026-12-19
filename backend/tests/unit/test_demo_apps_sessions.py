"""Demo-app sessions, CSRF, sign-out, expiry and the refresh backstop (Phase 4.2.2 / 4.2.3)."""

from __future__ import annotations

import asyncio
import uuid
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from starlette.requests import Request

from demo_apps.oidc.csrf import BadForm, read_form, same_origin_request, single_value, token_matches
from demo_apps.oidc.sessions import (
    MAX_TRANSACTIONS,
    SessionStore,
    SignedIn,
    StoreFull,
    Transaction,
)
from demo_apps.oidc.tokens import Organization
from tests.support.demo_apps import ACME, BETA, add_people, build_world
from tests.support.fake_oidc import LoginRequired
from tests.support.tokens import FakeClock


@pytest.fixture
def world():
    yield from build_world()


@pytest.fixture
def people(world):
    return add_people(world)


def signed_in(sid: str = "sid-1", subject: str | None = None) -> SignedIn:
    return SignedIn(
        subject=subject or str(uuid.uuid4()), session_id=sid, organization=Organization(*ACME), roles=frozenset({"user"}),
        name="A", auth_time=0, access_expires_at=10**10, csrf_token="csrf", nonce="n", id_token="ID.TOKEN.X",
        access_token="ACCESS.TOKEN.X", refresh_token="REFRESH-TOKEN-X",
    )


def store(clock: FakeClock, **kw) -> SessionStore:
    return SessionStore(idle_timeout_seconds=1800, absolute_timeout_seconds=36000, clock=clock, **kw)


# --------------------------------------------------------------------------- the store


def test_ids_are_random_and_only_their_hash_is_kept() -> None:
    clock = FakeClock()
    s = store(clock)
    value, session = s.create_pre_login()
    assert len(value) >= 43 and value not in session.key and session.key != value
    other, _ = s.create_pre_login()
    assert other != value


@pytest.mark.parametrize("value", [None, "", "unknown", "x" * 500])
def test_unknown_or_oversized_ids_find_nothing(value) -> None:
    assert store(FakeClock()).lookup(value).session is None


def test_idle_limit_is_30_minutes() -> None:
    clock = FakeClock()
    s = store(clock)
    pre, pre_session = s.create_pre_login()
    value, session = s.sign_in(pre_session, signed_in())
    clock.advance(1799)
    assert s.lookup(value).session is session
    s.touch(session)
    clock.advance(1801)
    lookup = s.lookup(value)
    assert lookup.session is None and lookup.expired == "idle"
    assert s.lookup(value).expired is None  # gone for good


def test_absolute_limit_is_10_hours_even_with_activity() -> None:
    clock = FakeClock()
    s = store(clock)
    _, pre = s.create_pre_login()
    value, session = s.sign_in(pre, signed_in())
    for _ in range(35):  # every 17 minutes for ~9.9 hours
        clock.advance(17 * 60)
        assert s.lookup(value).session is session
        s.touch(session)
    clock.advance(36000 - 35 * 17 * 60 + 1)
    assert s.lookup(value).expired == "absolute"


def test_pre_login_sessions_live_10_minutes() -> None:
    clock = FakeClock()
    s = store(clock)
    value, _ = s.create_pre_login()
    clock.advance(601)
    assert s.lookup(value).expired == "pre_login"


def test_sign_in_rotates_the_id_and_discards_the_pre_login_session() -> None:
    s = store(FakeClock())
    pre_value, pre = s.create_pre_login()
    value, session = s.sign_in(pre, signed_in())
    assert value != pre_value and s.lookup(pre_value).session is None and s.lookup(value).session is session


def test_back_channel_drop_ends_exactly_one_keycloak_sessions_local_sessions() -> None:
    s = store(FakeClock())
    alice = str(uuid.uuid4())
    values = {}
    for name, sid, subject in (("a1", "sid-A", alice), ("a2", "sid-A", alice), ("b", "sid-B", None)):
        _, pre = s.create_pre_login()
        values[name], _ = s.sign_in(pre, signed_in(sid, subject))
    ended = s.drop_keycloak_session("sid-A", subject=alice)
    assert len(ended) == 2
    assert s.lookup(values["a1"]).session is None and s.lookup(values["a2"]).session is None
    assert s.lookup(values["b"]).session is not None
    assert s.drop_keycloak_session("sid-A") == [] and s.sessions_of("sid-A") == 0


def test_back_channel_drop_respects_the_subject() -> None:
    s = store(FakeClock())
    _, pre = s.create_pre_login()
    value, _ = s.sign_in(pre, signed_in("sid-A", str(uuid.uuid4())))
    assert s.drop_keycloak_session("sid-A", subject=str(uuid.uuid4())) == []
    assert s.lookup(value).session is not None


def test_a_full_store_evicts_the_oldest_anonymous_session_never_a_signed_in_one() -> None:
    clock = FakeClock()
    s = store(clock, max_sessions=3)
    _, pre = s.create_pre_login()
    signed_value, _ = s.sign_in(pre, signed_in())
    oldest, _ = s.create_pre_login()
    clock.advance(1)
    s.create_pre_login()
    clock.advance(1)
    s.create_pre_login()  # full: the oldest anonymous one goes
    assert s.lookup(oldest).session is None
    assert s.lookup(signed_value).session is not None


def test_a_store_full_of_signed_in_sessions_refuses_new_anonymous_ones() -> None:
    s = store(FakeClock(), max_sessions=2)
    for _ in range(2):
        _, pre = s.create_pre_login()
        s.sign_in(pre, signed_in(str(uuid.uuid4())))
    with pytest.raises(StoreFull):
        s.create_pre_login()


def test_transactions_are_single_use_bounded_and_expire() -> None:
    clock = FakeClock()
    s = store(clock)
    _, pre = s.create_pre_login()
    for n in range(MAX_TRANSACTIONS + 1):
        s.add_transaction(pre, f"state-{n}", Transaction(nonce="n", code_verifier="v", created_at=clock.now,
                                                         return_to="/"))
        clock.advance(1)
    assert s.take_transaction(pre, "state-0") is None  # the oldest was dropped
    assert s.take_transaction(pre, "state-1") is not None
    assert s.take_transaction(pre, "state-1") is None  # single use
    clock.advance(601)
    assert s.take_transaction(pre, "state-2") is None  # expired


def test_tokens_never_appear_in_reprs() -> None:
    s = store(FakeClock())
    _, pre = s.create_pre_login()
    s.add_transaction(pre, "the-state", Transaction(nonce="the-nonce", code_verifier="the-verifier",
                                                    created_at=0, return_to="/"))
    text = repr(pre)
    assert "the-nonce" not in text and "the-verifier" not in text
    value, session = s.sign_in(pre, signed_in())
    text = repr(session)
    for secret in ("ID.TOKEN.X", "ACCESS.TOKEN.X", "REFRESH-TOKEN-X", "csrf"):
        assert secret not in text
    assert value not in text


# --------------------------------------------------------------------------- CSRF helpers and forms


def make_request(headers: dict[str, str], body: bytes = b"") -> Request:
    raw = [(k.lower().encode(), v.encode()) for k, v in headers.items()]

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    return Request({"type": "http", "method": "POST", "path": "/logout", "headers": raw}, receive)


@pytest.mark.parametrize(
    ("headers", "allowed"),
    [
        ({}, True),
        ({"Origin": "http://localhost:8001"}, True),
        ({"Origin": "http://localhost:8002"}, False),  # another port is another origin
        ({"Origin": "null"}, False),
        ({"Origin": "http://evil.example"}, False),
        ({"Sec-Fetch-Site": "same-origin", "Origin": "http://localhost:8001"}, True),
        ({"Sec-Fetch-Site": "same-site"}, False),  # localhost:8002 is "same-site" with :8001
        ({"Sec-Fetch-Site": "cross-site"}, False),
        ({"Sec-Fetch-Site": "none"}, True),
    ],
)
def test_same_origin_rules(headers, allowed) -> None:
    assert same_origin_request(make_request(headers), "http://localhost:8001") is allowed


def test_token_comparison() -> None:
    assert token_matches("abc", "abc")
    for presented in (None, "", "abd", "abc "):
        assert not token_matches("abc", presented)
    assert not token_matches("", "")


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("headers", "body", "reason"),
    [
        ({"Content-Type": "application/json"}, b"{}", "wrong_content_type"),
        ({"Content-Type": "multipart/form-data; boundary=x"}, b"", "wrong_content_type"),
        ({"Content-Type": "application/x-www-form-urlencoded"}, b"a=" + b"x" * 17000, "too_large"),
        ({"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "99999"}, b"a=1", "too_large"),
        ({"Content-Type": "application/x-www-form-urlencoded"}, "a=é".encode(), "undecodable"),
        ({"Content-Type": "application/x-www-form-urlencoded"}, b"&".join([b"a=1"] * 30), "undecodable"),
    ],
)
async def test_form_parsing_refusals(headers, body, reason) -> None:
    with pytest.raises(BadForm) as refused:
        await read_form(make_request(headers, body))
    assert refused.value.reason == reason


@pytest.mark.anyio
async def test_repeated_fields_are_never_guessed_at() -> None:
    form = await read_form(make_request({"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
                                        b"csrf_token=a&csrf_token=b&x=1"))
    assert single_value(form, "csrf_token") is None and single_value(form, "x") == "1"


# --------------------------------------------------------------------------- sign-out


def test_sign_out_ends_the_local_and_the_keycloak_session(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    sid = browser.signed_in_session(world.hr).session_id
    world.provider.requests.clear()
    response = browser.sign_out(world.hr)
    assert response.status_code == 303 and response.headers["location"] == "/signed-out"
    assert 'hr_session=""' in response.headers["set-cookie"] and "Max-Age=0" in response.headers["set-cookie"]
    assert world.hr.rp.store.sessions_of(sid) == 0
    assert not world.provider.sessions[sid].active  # Keycloak's session is gone, server to server
    (logout_request,) = [r for r in world.provider.requests if r.url.path.endswith("/logout")]
    form = parse_qs(logout_request.content.decode())
    assert set(form) == {"client_id", "refresh_token"} and "id_token_hint" not in str(logout_request.url)
    assert logout_request.headers["authorization"].startswith("Basic ")
    assert ("sign_out", "succeeded") in world.hr.rp.audit.actions()
    # Keycloak notifies every client of the session, including HR itself; HR has nothing left to end.
    assert world.deliver_backchannel() == [("hr-app", 200)]
    assert world.hr.rp.audit.recent[-1].get("sessions_ended") == "0"


def test_after_sign_out_the_next_sign_in_needs_the_passkey_again(world, people) -> None:
    """The shared-computer property (R-M3): no silent sign-in as the previous person."""
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    browser.sign_out(world.hr)
    with pytest.raises(LoginRequired):
        world.provider.authorize(browser.start_sign_in(world.hr), browser=browser.id)
    assert browser.get(world.hr, "/employees").status_code == 303


@pytest.mark.parametrize(
    ("csrf", "headers", "label"),
    [
        ("", {}, "missing token"),
        ("wrong", {}, "wrong token"),
        (None, {"Origin": "http://evil.example"}, "foreign origin"),
        (None, {"Origin": "http://localhost:8002"}, "the other application"),
        (None, {"Origin": "null"}, "opaque origin"),
        (None, {"Sec-Fetch-Site": "cross-site"}, "cross-site fetch"),
    ],
)
def test_sign_out_without_csrf_proof_is_refused_and_keeps_the_session(world, people, csrf, headers, label) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    sid = browser.signed_in_session(world.hr).session_id
    response = browser.sign_out(world.hr, csrf=csrf, headers=headers)
    assert response.status_code == 403, label
    assert world.provider.sessions[sid].active and browser.signed_in_session(world.hr) is not None
    assert ("csrf", "rejected") in world.hr.rp.audit.actions()


def test_another_sessions_csrf_token_does_not_work(world, people) -> None:
    alice, bob = world.browser("alice"), world.browser("bob")
    alice.sign_in(world.hr, "alice")
    bob.sign_in(world.hr, "bob")
    assert alice.sign_out(world.hr, csrf=bob.csrf_token(world.hr)).status_code == 403


def test_sign_out_is_post_only(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    assert browser.get(world.hr, "/logout").status_code == 405
    assert browser.signed_in_session(world.hr) is not None


def test_sign_out_with_a_non_form_body_is_refused(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    response = browser.post(world.hr, "/logout", json={"csrf_token": browser.csrf_token(world.hr)},
                            headers={"Origin": "http://localhost:8001"})
    assert response.status_code == 400 and browser.signed_in_session(world.hr) is not None


def test_sign_out_falls_back_to_keycloaks_page_without_id_token_hint(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    world.provider.logout_endpoint_status = 400
    response = browser.sign_out(world.hr)
    location = response.headers["location"]
    assert response.status_code == 303 and location.startswith(world.provider.base + "/logout?")
    params = parse_qs(urlsplit(location).query)
    assert params == {"client_id": ["hr-app"], "post_logout_redirect_uri": ["http://localhost:8001/"]}
    assert "Max-Age=0" in response.headers["set-cookie"] and browser.signed_in_session(world.hr) is None
    assert ("sign_out", "partial") in world.hr.rp.audit.actions()


def test_sign_out_when_keycloak_is_unreachable_from_the_server(world, people) -> None:
    """The server cannot end the Keycloak session, so the BROWSER is sent to Keycloak's own logout page (it
    may still reach Keycloak by another path); the local session is gone either way."""
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    world.provider.down = True
    response = browser.sign_out(world.hr)
    assert response.headers["location"].startswith(world.provider.base + "/logout?client_id=hr-app")
    assert browser.signed_in_session(world.hr) is None
    assert world.hr.rp.audit.recent[-1].get("keycloak") == "browser_confirmation"


def test_sign_out_when_keycloak_was_never_reachable_says_so(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    world.provider.down = True
    world.hr.rp.provider._metadata = None  # nothing cached: not even the logout page's address is known
    response = browser.sign_out(world.hr)
    assert response.headers["location"] == "/signed-out?incomplete=1"
    assert browser.signed_in_session(world.hr) is None
    page = browser.get(world.hr, "/signed-out?incomplete=1").text
    assert "could not be reached" in page and "Close the browser" in page


def _post_logout_without_session(browser, app, origin: str | None = None):
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if origin is not None:
        headers["Origin"] = origin
    return browser.post(app, "/logout", content="csrf_token=x", headers=headers)


def test_sign_out_after_the_local_session_expired_hands_over_to_keycloak(world, people) -> None:
    """Review F1: HR's local session idled out while Finance kept the Keycloak session alive. Signing out of HR
    must NOT say "single sign-on ended" (the refresh token is gone, the server cannot end it): the browser goes to
    Keycloak's own logout page, without id_token_hint, where a live session is confirmed and ended."""
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    browser.sign_in(world.finance)  # silent SSO
    world.clock.advance(31 * 60)  # HR idle; Finance (and Keycloak) still in use
    response = _post_logout_without_session(browser, world.hr, world.hr.settings.base_url)
    location = response.headers["location"]
    assert response.status_code == 303 and location != "/signed-out"
    assert location.startswith(world.provider.issuer + "/protocol/openid-connect/logout?")
    assert set(parse_qs(urlsplit(location).query)) == {"client_id", "post_logout_redirect_uri"}  # no hint
    assert ("sign_out", "partial") in world.hr.rp.audit.actions()
    assert world.hr.rp.audit.recent[-1].get("reason") == "idle"
    # nothing was posted to Keycloak's logout endpoint: no refresh token was left to post
    assert not [r for r in world.provider.requests if r.method == "POST" and r.url.path.endswith("/logout")]


def test_sign_out_without_any_session_hands_over_to_keycloak_too(world) -> None:
    browser = world.browser()
    response = _post_logout_without_session(browser, world.hr)
    assert response.status_code == 303
    assert response.headers["location"].startswith(world.provider.issuer + "/protocol/openid-connect/logout?")


def test_sign_out_without_a_session_from_another_site_is_refused(world) -> None:
    browser = world.browser()
    for origin in ("http://evil.example", world.finance.settings.base_url):  # Finance: same site, other origin
        assert _post_logout_without_session(browser, world.hr, origin).status_code == 403


def test_sign_out_without_a_session_when_keycloak_was_never_reachable(world) -> None:
    world.provider.down = True
    response = _post_logout_without_session(world.browser(), world.hr)
    assert response.headers["location"] == "/signed-out?incomplete=1"  # never the "SSO ended" message


def test_one_person_cannot_fill_the_store() -> None:
    """Review F2: repeated silent SSO sign-ins by ONE person ended with every other user's /login refused (503).
    Now a person keeps at most MAX_SESSIONS_PER_SUBJECT sessions per application; their oldest ones end first."""
    from demo_apps.oidc.sessions import MAX_SESSIONS_PER_SUBJECT

    clock = FakeClock()
    s = store(clock, max_sessions=25)
    subject = str(uuid.uuid4())
    values = []
    for _ in range(200):
        clock.advance(1)
        _, pre = s.create_pre_login()
        values.append(s.sign_in(pre, signed_in(subject=subject))[0])
    assert len(s) == MAX_SESSIONS_PER_SUBJECT == 5
    assert all(s.lookup(v).session is not None for v in values[-MAX_SESSIONS_PER_SUBJECT:])  # newest kept
    assert s.lookup(values[0]).session is None
    s.create_pre_login()  # somebody else can still start a sign-in


def test_the_per_person_cap_never_touches_other_people() -> None:
    from demo_apps.oidc.sessions import MAX_SESSIONS_PER_SUBJECT

    clock = FakeClock()
    s = store(clock)
    _, pre = s.create_pre_login()
    bob, _ = s.sign_in(pre, signed_in(sid="bob-sid", subject=str(uuid.uuid4())))
    alice = str(uuid.uuid4())
    for n in range(MAX_SESSIONS_PER_SUBJECT + 3):
        clock.advance(1)
        _, pre = s.create_pre_login()
        s.sign_in(pre, signed_in(sid=f"alice-{n}", subject=alice))
    assert s.lookup(bob).session is not None
    assert s.sessions_of("alice-0") == 0 and s.sessions_of(f"alice-{MAX_SESSIONS_PER_SUBJECT + 2}") == 1


# --------------------------------------------------------------------------- expiry through the application


def test_an_idle_session_expires_after_30_minutes(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    world.clock.advance(31 * 60)
    response = browser.get(world.hr, "/employees")
    assert response.status_code == 303 and "Max-Age=0" in response.headers["set-cookie"]
    expired = [e for e in world.hr.rp.audit.recent if e.action == "session" and e.outcome == "expired"]
    assert [e.get("reason") for e in expired] == ["idle"]


def test_activity_keeps_a_session_alive_until_the_absolute_limit(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    for _ in range(35):
        world.clock.advance(17 * 60)
        assert browser.get(world.hr, "/employees").status_code == 200  # renews tokens along the way
    world.clock.advance(60 * 60)
    response = browser.get(world.hr, "/employees")
    assert response.status_code == 303
    expired = [e for e in world.hr.rp.audit.recent if e.action == "session" and e.outcome == "expired"]
    assert expired and expired[-1].get("reason") == "absolute"


# --------------------------------------------------------------------------- the refresh backstop


def test_an_expired_access_token_is_renewed_with_rotation(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    before = browser.signed_in_session(world.hr)
    old_refresh, old_access = before.refresh_token, before.access_token
    world.clock.advance(301)
    assert browser.get(world.hr, "/employees").status_code == 200
    after = browser.signed_in_session(world.hr)
    assert after.refresh_token != old_refresh and after.access_token != old_access
    assert ("session", "renewed") in world.hr.rp.audit.actions()


def test_a_missed_back_channel_notification_is_caught_by_the_backstop(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    sid = browser.signed_in_session(world.hr).session_id
    world.provider.silently_end_session(sid)  # Keycloak ended it; the notification never arrived
    assert browser.get(world.hr, "/employees").status_code == 200  # still inside the access-token lifetime
    world.clock.advance(301)
    response = browser.get(world.hr, "/employees")
    assert response.status_code == 303 and "Max-Age=0" in response.headers["set-cookie"]
    assert world.hr.rp.audit.recent[-1].get("reason") == "refresh_refused"


def test_a_role_removed_in_keycloak_ends_the_session_at_the_next_renewal(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    people["alice"].roles["hr-app"].clear()
    world.clock.advance(301)
    assert browser.get(world.hr, "/employees").status_code == 303
    assert world.hr.rp.audit.recent[-1].get("reason") == "renewal_role_removed"


def test_an_organization_change_ends_the_session_at_the_next_renewal(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    people["alice"].organizations = dict([BETA])
    world.clock.advance(301)
    assert browser.get(world.hr, "/employees").status_code == 303
    assert world.hr.rp.audit.recent[-1].get("reason") == "renewal_organization_changed"


def test_a_disabled_account_ends_the_session_at_the_next_renewal(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    people["alice"].enabled = False
    world.clock.advance(301)
    assert browser.get(world.hr, "/employees").status_code == 303


def test_keycloak_down_during_renewal_serves_nothing_but_keeps_the_session(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    world.clock.advance(301)
    world.provider.down = True
    response = browser.get(world.hr, "/employees")
    assert response.status_code == 503 and "Employee directory" not in response.text
    world.provider.down = False
    assert browser.get(world.hr, "/employees").status_code == 200


def test_a_reused_refresh_token_ends_the_session(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    session = browser.signed_in_session(world.hr)
    stolen = session.refresh_token
    world.clock.advance(301)
    browser.get(world.hr, "/employees")  # legitimate renewal uses `stolen` once
    world.provider.handler(httpx.Request(  # the thief replays it -> Keycloak kills the whole chain (K22)
        "POST", world.provider.base + "/token",
        headers={"Authorization": world.provider.requests[-1].headers["authorization"],
                 "Content-Type": "application/x-www-form-urlencoded"},
        content=f"grant_type=refresh_token&refresh_token={stolen}",
    ))
    world.clock.advance(301)
    assert browser.get(world.hr, "/employees").status_code == 303


def test_a_renewal_that_changes_the_keycloak_session_is_refused(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    world.provider.tamper["id_token"] = lambda c: {**c, "sid": "a-different-session"}
    world.provider.tamper["access_token"] = lambda c: {**c, "sid": "a-different-session"}
    world.clock.advance(301)
    assert browser.get(world.hr, "/employees").status_code == 303
    assert world.hr.rp.audit.recent[-1].get("reason") == "renewal_identity_changed"


@pytest.mark.anyio
async def test_concurrent_requests_share_one_renewal(world, people, monkeypatch) -> None:
    """Keycloak treats a reused refresh token as theft (K22), so two requests must never both renew."""
    from demo_apps.oidc import freshness
    from demo_apps.oidc.freshness import ensure_fresh

    real_token_request = freshness.token_request

    async def slow_token_request(*args, **kwargs):
        # The in-process fake answers without ever suspending, which would run the five requests one after
        # another. A real network call suspends: yield here so the requests genuinely overlap and the others
        # must wait for the lock (mutation testing showed the test was blind without this).
        await asyncio.sleep(0.01)
        return await real_token_request(*args, **kwargs)

    monkeypatch.setattr(freshness, "token_request", slow_token_request)
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    session = browser.signed_in_session(world.hr)
    rp = world.hr.rp
    world.clock.advance(301)
    world.provider.requests.clear()
    results = await asyncio.gather(
        *[ensure_fresh(session, settings=rp.settings, provider=rp.provider, verifier=rp.verifier) for _ in range(5)]
    )
    assert sorted(results) == [False, False, False, False, True]
    grants = [r for r in world.provider.requests if r.url.path.endswith("/token")]
    assert len(grants) == 1
