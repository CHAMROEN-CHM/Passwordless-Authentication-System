"""Phase 4.4: HR and Finance together - single sign-on, single logout, back-channel logout, replay,
cross-tenant
and cross-application isolation. Real applications, one fake Keycloak, one browser cookie jar for all ports."""

from __future__ import annotations

import re
import uuid

import pytest

from demo_apps.finance.main import invoices
from demo_apps.hr.main import employees
from tests.support.demo_apps import ACME, BETA, add_people, build_world, post_logout_token
from tests.support.fake_oidc import REMOVE, LoginRequired
from tests.support.tokens import new_signing_key


@pytest.fixture
def world():
    yield from build_world()


@pytest.fixture
def people(world):
    return add_people(world)


# --------------------------------------------------------------------------- single sign-on


def test_one_passkey_sign_in_opens_both_applications(world, people) -> None:
    browser = world.browser()
    assert browser.sign_in(world.hr, "alice").status_code == 303
    assert browser.sign_in(world.finance).status_code == 303  # no user: Keycloak answers silently
    assert world.provider.interactive_logins == 1
    hr, finance = browser.signed_in_session(world.hr), browser.signed_in_session(world.finance)
    assert hr.session_id == finance.session_id  # ONE Keycloak session
    assert hr.subject == finance.subject
    assert browser.get(world.hr, "/employees").status_code == 200
    assert browser.get(world.finance, "/invoices").status_code == 200


def test_each_application_keeps_its_own_cookie_and_session(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    browser.sign_in(world.finance)
    assert browser.session_value(world.hr) != browser.session_value(world.finance)
    assert browser.csrf_token(world.hr) != browser.csrf_token(world.finance)
    assert browser.signed_in_session(world.hr).access_token != browser.signed_in_session(world.finance).access_token


# --------------------------------------------------------------------------- single logout


def test_signing_out_of_hr_ends_finance_too(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    browser.sign_in(world.finance)
    assert browser.sign_out(world.hr).status_code == 303
    delivered = dict(world.deliver_backchannel())
    assert delivered == {"hr-app": 200, "finance-app": 200}
    assert browser.get(world.finance, "/invoices").status_code == 303  # Finance's session is gone
    assert browser.get(world.hr, "/employees").status_code == 303
    with pytest.raises(LoginRequired):  # and the next sign-in needs the passkey again
        world.provider.authorize(browser.start_sign_in(world.finance), browser=browser.id)


def test_signing_out_of_finance_ends_hr_too(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.finance, "alice")
    browser.sign_in(world.hr)
    browser.sign_out(world.finance)
    world.deliver_backchannel()
    assert browser.get(world.hr, "/employees").status_code == 303


def test_back_channel_logout_ends_only_the_matching_keycloak_session(world, people) -> None:
    first, second = world.browser("laptop"), world.browser("phone")
    first.sign_in(world.hr, "alice")
    second.sign_in(world.hr, "alice")  # the same person, a second Keycloak session
    other = world.browser("bob")
    other.sign_in(world.hr, "bob")
    first.sign_out(world.hr)
    world.deliver_backchannel()
    assert first.get(world.hr, "/employees").status_code == 303
    assert second.get(world.hr, "/employees").status_code == 200  # alice's other session is untouched
    assert other.get(world.hr, "/employees").status_code == 200


def test_an_admin_logout_in_keycloak_reaches_every_application(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    browser.sign_in(world.finance)
    world.provider.admin_logout("alice")
    results = world.deliver_backchannel()
    assert sorted(results) == [("finance-app", 200), ("hr-app", 200)]
    accepted = [e for e in world.hr.rp.audit.recent if e.action == "backchannel_logout"]
    assert accepted[-1].outcome == "accepted" and accepted[-1].get("sessions_ended") == "1"
    assert browser.get(world.hr, "/").status_code == 200 and "Sign in" in browser.get(world.hr, "/").text
    assert browser.get(world.finance, "/invoices").status_code == 303


# --------------------------------------------------------------------------- back-channel attacks


def _sign_in_both(world, user="alice"):
    browser = world.browser()
    browser.sign_in(world.hr, user)
    browser.sign_in(world.finance)
    return browser, browser.signed_in_session(world.hr)


def test_a_replayed_logout_token_is_refused(world, people) -> None:
    browser, session = _sign_in_both(world)
    token = world.provider.logout_token("hr-app", session.session_id, session.subject)
    assert post_logout_token(world.hr.client, token).status_code == 200
    assert post_logout_token(world.hr.client, token).status_code == 400
    assert world.hr.rp.audit.recent[-1].get("reason") == "replayed_jti"


def test_a_captured_logout_token_cannot_end_a_later_session(world, people) -> None:
    browser, session = _sign_in_both(world)
    captured = world.provider.logout_token("hr-app", session.session_id, session.subject)
    assert post_logout_token(world.hr.client, captured).status_code == 200
    browser.sign_in(world.hr, "alice")  # a NEW Keycloak session (the old one is still alive in Keycloak here)
    assert post_logout_token(world.hr.client, captured).status_code == 400  # jti already used
    world.clock.advance(400)
    assert post_logout_token(world.hr.client, captured).status_code == 400  # and now also too old / expired


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"_key": new_signing_key("fake-keycloak-sig")}, "bad_signature"),
        ({"_key": new_signing_key("unknown-kid")}, "unknown_kid"),
        ({"iss": "http://localhost:8080/realms/accesshub"}, "wrong_issuer"),
        ({"aud": "finance-app"}, "wrong_audience"),
        ({"events": {}}, "logout_event_missing"),
        ({"nonce": "n"}, "logout_token_has_nonce"),
        ({"sid": REMOVE}, "missing_claim:sid"),
        ({"jti": REMOVE}, "missing_claim:jti"),
        ({"_headers": {"typ": "JWT"}}, "wrong_header_type"),
    ],
)
def test_invalid_logout_tokens_end_nothing(world, people, overrides, reason) -> None:
    browser, session = _sign_in_both(world)
    token = world.provider.logout_token("hr-app", session.session_id, session.subject, **overrides)
    response = post_logout_token(world.hr.client, token)
    assert response.status_code == 400 and response.json() == {"error": "invalid_request"}
    assert world.hr.rp.audit.recent[-1].get("reason") == reason
    assert browser.get(world.hr, "/employees").status_code == 200


def test_an_expired_logout_token_ends_nothing(world, people) -> None:
    browser, session = _sign_in_both(world)
    token = world.provider.logout_token("hr-app", session.session_id, session.subject)
    world.clock.advance(400)
    assert post_logout_token(world.hr.client, token).status_code == 400
    assert world.hr.rp.audit.recent[-1].get("reason") in {"expired", "logout_token_too_old"}


def test_a_finance_logout_token_cannot_end_an_hr_session(world, people) -> None:
    browser, session = _sign_in_both(world)
    token = world.provider.logout_token("finance-app", session.session_id, session.subject)
    assert post_logout_token(world.hr.client, token).status_code == 400  # audience is finance-app
    assert browser.get(world.hr, "/employees").status_code == 200


def test_a_logout_token_naming_another_subject_ends_nothing(world, people) -> None:
    browser, session = _sign_in_both(world)
    token = world.provider.logout_token("hr-app", session.session_id, str(uuid.uuid4()))
    assert post_logout_token(world.hr.client, token).status_code == 200
    assert world.hr.rp.audit.recent[-1].get("sessions_ended") == "0"
    assert browser.get(world.hr, "/employees").status_code == 200


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        ("logout_token=a&logout_token=b", "application/x-www-form-urlencoded"),
        ("", "application/x-www-form-urlencoded"),
        ('{"logout_token": "x"}', "application/json"),
        ("logout_token=" + "x" * 17000, "application/x-www-form-urlencoded"),
    ],
)
def test_malformed_back_channel_requests_are_refused(world, people, body, content_type) -> None:
    response = world.hr.client.post("/backchannel-logout", content=body, headers={"Content-Type": content_type})
    assert response.status_code == 400 and response.headers["cache-control"] == "no-store"


def test_the_back_channel_endpoint_ignores_cookies_and_needs_no_csrf(world, people) -> None:
    browser, session = _sign_in_both(world)
    token = world.provider.logout_token("hr-app", session.session_id, session.subject)
    # posted WITHOUT the browser's cookie jar (as Keycloak does) - the signed token alone authenticates the call
    world.hr.client._cookies = type(browser.cookies)()
    assert post_logout_token(world.hr.client, token).status_code == 200
    assert browser.get(world.hr, "/employees").status_code == 303


# --------------------------------------------------------------------------- cross-application isolation


def test_an_hr_session_does_not_authorize_finance(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    assert "hr_session" in {c.name for c in browser.cookies.jar}  # the browser DOES send it to :8002 (E8)
    assert browser.get(world.finance, "/invoices").status_code == 303  # ... and Finance ignores it


def test_a_finance_session_does_not_authorize_hr(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.finance, "alice")
    assert browser.get(world.hr, "/employees").status_code == 303


def test_copying_the_hr_cookie_value_into_the_finance_cookie_does_not_work(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    browser.cookies.set("finance_session", browser.session_value(world.hr), domain="localhost.local", path="/")
    assert browser.get(world.finance, "/invoices").status_code == 303  # separate stores, separate processes


def test_each_application_reads_only_its_own_cookie_name(world, people) -> None:
    """A valid Finance session id under ANOTHER cookie name is not a Finance session (found by mutation testing:
    an app that fell back to "any cookie" was not detected, because the separate stores hid it)."""
    browser = world.browser()
    browser.sign_in(world.finance, "alice")
    finance_value = browser.session_value(world.finance)
    assert browser.get(world.finance, "/invoices").status_code == 200
    browser.cookies.delete("finance_session")
    browser.cookies.set("hr_session", finance_value, domain="localhost.local", path="/")
    assert browser.get(world.finance, "/invoices").status_code == 303
    assert browser.get(world.hr, "/employees").status_code == 303  # and HR does not know the value either


def test_hr_only_people_are_refused_by_finance_and_vice_versa(world, people) -> None:
    hana = world.browser("hana")
    hana.sign_in(world.hr, "hana")
    assert hana.sign_in(world.finance).status_code == 403  # silent SSO, but no finance-app role
    assert hana.get(world.hr, "/employees").status_code == 200  # HR is unaffected
    fred = world.browser("fred")
    fred.sign_in(world.finance, "fred")
    assert fred.sign_in(world.hr).status_code == 403


def test_hr_pages_do_not_exist_in_finance(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.finance, "alice")
    assert browser.get(world.finance, "/employees").status_code == 404
    browser.sign_in(world.hr)
    assert browser.get(world.hr, "/invoices").status_code == 404


# --------------------------------------------------------------------------- cross-tenant isolation


def test_each_organization_sees_only_its_own_records(world, people) -> None:
    alice, bob = world.browser("alice"), world.browser("bob")
    alice.sign_in(world.hr, "alice")
    bob.sign_in(world.hr, "bob")
    acme_names = {r.get("name") for r in employees(ACME[1])}
    acme_ids = {str(r.id) for r in employees(ACME[1])}
    beta_ids = {str(r.id) for r in employees(BETA[1])}
    assert acme_ids.isdisjoint(beta_ids)
    alice_page, bob_page = alice.get(world.hr, "/employees").text, bob.get(world.hr, "/employees").text
    assert acme_ids <= set(re.findall(r"/employees/([0-9a-f-]{36})", alice_page))
    assert set(re.findall(r"/employees/([0-9a-f-]{36})", bob_page)).isdisjoint(acme_ids)
    assert any(name in alice_page for name in acme_names)


@pytest.mark.parametrize(("app_name", "build", "path"), [("hr", employees, "/employees"),
                                                         ("finance", invoices, "/invoices")])
def test_another_organizations_record_is_not_found(world, people, app_name, build, path) -> None:
    app = getattr(world, app_name)
    bob = world.browser("bob")  # beta-corp
    bob.sign_in(app, "bob")
    acme_record = build(ACME[1])[0]
    response = bob.get(app, f"{path}/{acme_record.id}")
    assert response.status_code == 404
    assert acme_record.fields[0][1] not in response.text
    unknown = bob.get(app, f"{path}/{uuid.uuid4()}")
    assert unknown.status_code == 404 and unknown.text == response.text  # no existence oracle
    assert bob.get(app, f"{path}/not-a-uuid").status_code == 404
    own = build(BETA[1])[0]
    assert bob.get(app, f"{path}/{own.id}").status_code == 200
    assert ("record", "not_found") in app.rp.audit.actions()


@pytest.mark.parametrize("build", [employees, invoices])
def test_the_record_lookup_filters_by_organization_even_when_given_foreign_records(build) -> None:
    """Defence in depth: `find` checks the organization itself, so a caller that ever passed a mixed list (a
    future shared store, a caching bug) still could not leak another tenant's record. Found by mutation testing:
    the page tests could not see this layer, because the pages only ever pass the person's own records."""
    from demo_apps.tenant_data import find

    mixed = [*build(ACME[1]), *build(BETA[1])]
    acme_record, beta_record = build(ACME[1])[0], build(BETA[1])[0]
    assert find(mixed, BETA[1], str(beta_record.id)) == beta_record
    assert find(mixed, BETA[1], str(acme_record.id)) is None
    assert find(mixed, ACME[1], str(acme_record.id)) == acme_record
    assert find(mixed, ACME[1], str(acme_record.id).upper()) == acme_record  # canonical UUID parsing
    for malformed in ("", "not-a-uuid", str(acme_record.id) + "x", "../" + str(acme_record.id)):
        assert find(mixed, ACME[1], malformed) is None


def test_the_organization_comes_from_the_tokens_not_the_request(world, people) -> None:
    bob = world.browser("bob")
    bob.sign_in(world.hr, "bob")
    acme_id = employees(ACME[1])[0].id
    for attempt in (f"/employees/{acme_id}?organization={ACME[1]}", f"/employees/{acme_id}?org=acme"):
        assert bob.get(world.hr, attempt, headers={"X-Organization": str(ACME[1])}).status_code == 404


def test_a_member_of_two_organizations_reaches_neither_application(world, people) -> None:
    browser = world.browser()
    assert browser.sign_in(world.hr, "dual").status_code == 403
    assert browser.sign_in(world.finance).status_code == 403
    assert world.provider.interactive_logins == 1  # SSO worked; the APPLICATIONS refused (fail closed)


# --------------------------------------------------------------------------- audit


def test_audit_trail_of_a_full_journey(world, people) -> None:
    browser = world.browser()
    browser.sign_in(world.hr, "alice")
    browser.get(world.hr, "/employees")
    browser.sign_out(world.hr)
    world.deliver_backchannel()
    actions = world.hr.rp.audit.actions()
    for expected in (("sign_in", "succeeded"), ("records", "listed"), ("sign_out", "succeeded"),
                     ("backchannel_logout", "accepted")):
        assert expected in actions
    signed_in = next(e for e in world.hr.rp.audit.recent if e.action == "sign_in")
    assert signed_in.get("subject") == people["alice"].sub and signed_in.get("organization") == str(ACME[1])


def test_a_logout_token_with_a_header_pyjwt_refuses_gets_400_not_500(world, people) -> None:
    """Review F3: a non-string `kid` raised an exception that escaped the unauthenticated endpoint as a 500."""
    import base64
    import json

    def part(value) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    token = f"{part({'alg': 'RS256', 'typ': 'logout+jwt', 'kid': 123})}.{part({'sid': 'x'})}.c2ln"
    response = post_logout_token(world.hr.client, token)
    assert response.status_code == 400 and response.json() == {"error": "invalid_request"}
    assert world.hr.rp.audit.recent[-1].get("reason") == "malformed"
