"""Phase 3.8b: sessions in the REAL portal - protected pages, reloads, callbacks that must be refused, ID tokens that
must not be trusted, renewal against the real Keycloak, and sign-out.

Each test borrows the onboarded employee's passkey in a FRESH browser (fixture `employee_browser`). Faults come only
from the test side: Playwright routes (failed or tampered responses), the browser's clock, the browser's own
storage, and the temporary realm's admin API. The portal is the unmodified production build.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from tests.e2e.support import CALLBACK, KEYCLOAK, PORTAL, PORTAL_CLIENT
from tests.e2e_portal.journey import ACCOUNT_HEADING, sign_in_from_start_page, wait_for_passkeys
from tests.e2e_portal.support import (
    API,
    ME,
    SYNC,
    PortalPerson,
    assert_clean_browser,
    is_jwks_request,
    origin,
)

pytestmark = pytest.mark.portal_e2e

SIGNED_OUT_HEADING = "Sign in to see your account"
FAILED_HEADING = "Sign-in could not be completed"
UNSAFE = "This sign-in could not be completed safely"
KEYS_UNREACHABLE = "AccessHub can't reach the sign-in service right now"


def failure_message(person: PortalPerson) -> str:
    person.expect_heading(FAILED_HEADING)
    return person.page.get_by_role("alert").inner_text()


def assert_no_session_started(person: PortalPerson) -> None:
    """The portal never asked the API anything, and its account page asks for a sign-in."""
    assert person.api_calls() == []
    person.open("/account")
    person.expect_heading(SIGNED_OUT_HEADING)
    assert person.api_calls() == []
    assert_clean_browser(person)  # inspected from a portal page (the person may have been on Keycloak's)


# ------------------------------------------------------------------ D: protected pages and reloads


def test_the_account_page_needs_a_session(people) -> None:
    person = people()
    person.open("/account")
    person.expect_heading(SIGNED_OUT_HEADING)
    assert person.button("Sign in").is_visible()
    person.open("/")
    assert person.button("Sign in with your passkey").is_visible()
    assert person.api_calls() == [] and person.token_grants() == []
    assert_clean_browser(person)


def test_a_reload_ends_the_session_and_only_a_new_sign_in_brings_it_back(signed_in_employee, wallet) -> None:
    person = signed_in_employee
    person.page.reload()
    person.expect_heading(SIGNED_OUT_HEADING)  # the tokens lived in this page's memory only
    assert person.api_calls() == [(*ME, 200), (*SYNC, 200)]  # nothing was asked after the reload
    state = person.browser_state()
    assert state["localStorage"] == [] and state["sessionStorage"] == []
    person.open("/")
    assert person.button("Sign in with your passkey").is_visible()  # direct navigation: still signed out

    # A new OIDC sign-in brings the session back. (Measured in step 3.9: because the portal asks for the organization
    # scope, Keycloak runs a passkey ceremony again instead of answering from its existing session.)
    person.sign_in_with_portal_button("Sign in with your passkey")
    person.expect_heading(ACCOUNT_HEADING)
    person.page.get_by_text(wallet.employee.email, exact=True).wait_for()
    assert person.token_grants() == ["authorization_code", "authorization_code"]
    assert_clean_browser(person)


# ------------------------------------------------------------------ D: callbacks that must be refused


def test_a_replayed_or_forged_callback_is_refused(signed_in_employee) -> None:
    person = signed_in_employee
    (used,) = [s.url for s in person.sent if s.url.startswith(f"{CALLBACK}?")]

    person.page.goto(used)  # the same callback address again (a new page load, e.g. from the history)
    assert UNSAFE in failure_message(person)
    person.page.goto(f"{CALLBACK}?code=forged-code&state={'f' * 32}")  # a state this tab never created
    assert UNSAFE in failure_message(person)
    person.page.goto(CALLBACK)  # nothing at all (K21: Keycloak's "Back to application" link): refused, calmly
    person.expect_heading("Sign in to continue")
    assert "There is no sign-in to finish here" in person.page.get_by_role("status").inner_text()

    assert person.token_grants() == ["authorization_code"]  # none of them reached the token endpoint
    assert person.api_calls() == [(*ME, 200), (*SYNC, 200)]  # and none started a session
    person.open("/account")
    person.expect_heading(SIGNED_OUT_HEADING)
    assert_clean_browser(person)


# Runs in the callback page BEFORE the portal's own code, as an attacker with access to this tab's storage could:
# the stored sign-in transaction gets another nonce than the one sent to Keycloak.
NONCE_TAMPERING = """(() => {
  if (location.origin !== 'http://localhost:5173' || location.pathname !== '/auth/callback') return
  for (const key of Object.keys(sessionStorage)) {
    if (!key.startsWith('oidc.')) continue
    const transaction = JSON.parse(sessionStorage.getItem(key))
    if (!transaction || !transaction.data) continue
    transaction.data.nonce = 'A'.repeat(43)       // the nonce the portal's own ID-token check uses (step 2)
    if (%s) transaction.nonce = 'A'.repeat(43)    // the nonce oidc-client-ts checks
    sessionStorage.setItem(key, JSON.stringify(transaction))
  }
})()"""


@pytest.mark.parametrize("library_too", [False, True], ids=["portal-check", "library-and-portal-checks"])
def test_an_id_token_for_another_nonce_never_starts_a_session(employee_browser, library_too) -> None:
    person = employee_browser
    person.context.add_init_script(NONCE_TAMPERING % ("true" if library_too else "false"))
    sign_in_from_start_page(person)

    assert UNSAFE in failure_message(person)
    assert person.token_grants() == ["authorization_code"]  # Keycloak answered; the ANSWER was refused
    # Which check refused it: with only the portal's nonce changed, the library accepted the token and the portal's
    # verifier (which fetches Keycloak's keys first) refused it; with both changed, the library refused it first.
    assert (person.index_of(is_jwks_request) >= 0) is (not library_too)
    assert_no_session_started(person)


def test_an_id_token_with_a_bad_signature_never_starts_a_session(employee_browser) -> None:
    person = employee_browser

    def break_the_signature(route) -> None:
        response = route.fetch()  # Keycloak's real answer...
        body = response.json()
        head, payload, signature = body["id_token"].split(".")
        flipped = ("B" if signature[0] == "A" else "A") + signature[1:]
        body["id_token"] = f"{head}.{payload}.{flipped}"  # ...with one signature character changed
        route.fulfill(response=response, json=body)

    person.page.route("**/protocol/openid-connect/token", break_the_signature)
    sign_in_from_start_page(person)

    assert UNSAFE in failure_message(person)
    assert person.index_of(is_jwks_request) >= 0  # the portal's verifier ran (fetched the keys) and refused
    assert_no_session_started(person)


def test_an_expired_id_token_never_starts_a_session(employee_browser) -> None:
    person = employee_browser
    # The browser's clock runs two hours ahead: every ID token Keycloak issues is expired from its point of view.
    person.context.clock.install(time=datetime.now(UTC) + timedelta(hours=2))
    sign_in_from_start_page(person)

    assert UNSAFE in failure_message(person)
    assert person.index_of(is_jwks_request) >= 0
    assert_no_session_started(person)


@pytest.mark.parametrize(
    ("blocked", "message"),
    [("**/protocol/openid-connect/token", UNSAFE), ("**/protocol/openid-connect/certs", KEYS_UNREACHABLE)],
    ids=["code-exchange", "keycloak-keys"],
)
def test_a_network_failure_during_the_callback_never_starts_a_session(
    employee_browser, blocked, message
) -> None:
    person = employee_browser
    person.page.route(blocked, lambda route: route.abort("failed"))
    sign_in_from_start_page(person)

    assert message in failure_message(person)
    assert person.button("Sign in again").is_visible()
    assert_no_session_started(person)


def test_a_failed_passkey_check_never_reaches_the_portal(employee_browser) -> None:
    person = employee_browser
    person.set_user_verified(False)  # this time the device cannot confirm the person
    try:
        person.open("/")
        person.sign_in_with_portal_button("Sign in with your passkey", passkey=False)
        person.page.locator("#authenticateWebAuthnButton").click()
        assert person.wait_for_text("Passkey Error") == "Passkey Error"
    finally:
        person.set_user_verified(True)
    assert [s.url for s in person.sent if s.url.startswith(CALLBACK)] == []  # Keycloak sent no one back
    assert person.token_grants() == []
    assert_no_session_started(person)


# ------------------------------------------------------------------ renewal against the real Keycloak


def _unavailable_once(person: PortalPerson) -> None:
    """The first /me answer becomes a 503 (the real request is made; only its answer is replaced), so the account page
    offers "Try again" - the one place where the portal calls the API again in the same session."""

    def answer_503(route) -> None:
        response = route.fetch()
        route.fulfill(response=response, status=503, json={"detail": "Please try again in a few minutes."})

    person.page.route(f"{API}/api/v1/me", answer_503, times=1)


def _signed_in_then_unavailable(person: PortalPerson) -> None:
    person.context.clock.install()  # the real time, flowing - but now the test can move the browser's clock
    _unavailable_once(person)
    sign_in_from_start_page(person)
    person.page.get_by_role("alert").get_by_text("AccessHub can't be reached right now").wait_for()


def test_renewal_on_demand_uses_the_refresh_token_once_and_the_new_access_token(
    employee_browser, wallet
) -> None:
    person = employee_browser
    _signed_in_then_unavailable(person)
    person.page.clock.fast_forward("04:50")  # the 5-minute access token now has 10 seconds left

    person.click("Try again")
    person.page.get_by_text(wallet.employee.email, exact=True).wait_for()
    wait_for_passkeys(person)

    assert person.token_grants() == [
        "authorization_code",
        "refresh_token",
    ]  # renewed once, with the refresh token
    assert person.api_calls() == [(*ME, 503), (*ME, 200), (*SYNC, 200)]
    access, refresh = person.issued("access_token"), person.issued("refresh_token")
    sent_tokens = [
        s.headers.get("authorization")
        for s in person.sent
        if s.method == "GET" and s.url == f"{API}/api/v1/me"
    ]
    used_new_token = [header == f"Bearer {access[1]}" for header in sent_tokens]
    assert used_new_token == [False, True]  # the retry carried the NEW access token
    (sync,) = [s for s in person.sent if (s.method, s.url) == ("POST", f"{API}{SYNC[1]}")]
    assert sync.headers.get("authorization") == f"Bearer {access[1]}"  # so did the passkeys card
    new_refresh_token = refresh[0] != refresh[1]
    assert new_refresh_token, (
        "Keycloak issued a new refresh token; the portal keeps only the new one (in memory)"
    )
    assert_clean_browser(person)  # the renewed tokens are not persisted anywhere either


def test_a_refused_renewal_ends_the_session(employee_browser, wallet, realm) -> None:
    person = employee_browser
    _signed_in_then_unavailable(person)
    # Keycloak ends every session of this person (as an administrator or a password-less "sign out everywhere"
    # would): the refresh token is no longer valid.
    realm.api.request("POST", f"/users/{wallet.employee.keycloak_user_id}/logout")
    person.page.clock.fast_forward("04:50")

    person.click("Try again")

    person.expect_heading("Your session has ended")
    assert person.button("Sign in again").is_visible()
    assert person.token_grants() == ["authorization_code", "refresh_token"]
    assert person.api_calls() == [(*ME, 503)]  # the ended session never reached the API again
    assert_clean_browser(person)


# ------------------------------------------------------------------ E: sign-out


# Installed in the account page just before "Sign out": the portal page itself reports, through a Playwright binding,
# (1) the moment it shows its signing-out state - what it displays and when - and (2) the moment it starts to LEAVE
# (`beforeunload`, which the browser fires before it sends the navigation request) and whether the marker transaction
# still exists then. (The navigation to Keycloak is NOT held: measured on this Chromium, a page whose cross-site
# navigation is paused by a route answers no inspection at all - page.evaluate, page.content and even DevTools
# Runtime.evaluate hang until the request is released.)
SIGN_OUT_WITNESS = """() => {
  new MutationObserver(() => {
    const heading = document.querySelector('h1')?.textContent ?? ''
    if (heading === 'Signing you out') {
      window.__accesshubTestWitness({ event: 'heading', at: Date.now(), heading, text: document.body.innerText,
                                      sessionStorageKeys: Object.keys(sessionStorage) })
    }
  }).observe(document, { subtree: true, childList: true, characterData: true })
  window.addEventListener('beforeunload', () => {
    window.__accesshubTestWitness({ event: 'beforeunload', at: Date.now(),
                                    markerPresent: sessionStorage.getItem('oidc.e2e-marker') !== null })
  })
}"""
# A fresh, well-formed OIDC transaction record under the library's "oidc." prefix. oidc-client-ts's own clearStaleState()
# (which also runs while the logout request is built) removes only unreadable or 15-minute-old records, so in this
# sign-out ONLY the portal's discardSignIn() deletes it - after removing the tokens (pinned below from the source).
MARKER = "oidc.e2e-marker"
PLANT_MARKER = """(key) => {
  sessionStorage.setItem(key, JSON.stringify({ id: 'e2e-marker', created: Math.floor(Date.now() / 1000),
                                               request_type: 'si:r' }))
  return sessionStorage.getItem(key) !== null
}"""
OIDC_SOURCE = Path(__file__).resolve().parents[3] / "frontend" / "src" / "auth" / "oidc.ts"


def discard_sign_in_removes_tokens_before_transaction_keys() -> bool:
    """The marker proves token clearing only because discardSignIn() awaits removeUser() (the tokens) BEFORE it
    deletes the tab's OIDC transaction keys. Read from the portal's own source, so a reordering fails this test."""
    source = OIDC_SOURCE.read_text(encoding="utf-8")
    body = source[source.index("export async function discardSignIn(") :]
    body = body[: body.index("\n}\n")]  # up to the function's closing brace
    tokens_at, keys_at = body.find("await manager.removeUser()"), body.find("await transactions.remove(key)")
    return 0 <= tokens_at < keys_at


STEP_MS = 15_000  # explicit limit for each browser step below


def test_sign_out_ends_the_tab_first_and_sends_no_token(signed_in_employee, wallet, realm) -> None:
    person = signed_in_employee
    witnessed: list[dict] = []
    person.context.expose_binding(
        "__accesshubTestWitness", lambda _source, snapshot: witnessed.append(snapshot)
    )
    person.page.evaluate(SIGN_OUT_WITNESS)  # nothing is pending yet: an ordinary, answered evaluation
    assert person.page.evaluate(PLANT_MARKER, MARKER) is True
    sent_before_sign_out = len(person.sent)
    sessions_before = len(realm.api.get(f"/users/{wallet.employee.keycloak_user_id}/sessions"))
    # The session's tokens (test-side only). They were captured when Keycloak's answer arrived (support.py,
    # step 3.9): Chromium drops a page's response bodies once the browser navigates away, so reading them only now or
    # later could silently compare nothing.
    old = {kind: person.issued(kind)[0] for kind in ("access_token", "refresh_token", "id_token")}
    have_old = all(isinstance(value, str) and len(value) > 20 for value in old.values())
    assert have_old, "the signed-in session's tokens must be readable before the sign-out"
    old_tokens = {f"pre-sign-out {kind}": value for kind, value in old.items()}

    with person.page.expect_request(
        lambda r: "/protocol/openid-connect/logout?" in r.url, timeout=STEP_MS
    ) as leaving:
        person.button("Sign out").click(timeout=STEP_MS)
    # The logout address, checked FIRST: the client and the registered return address only - no id_token_hint.
    query = parse_qs(urlsplit(leaving.value.url).query)
    names = sorted(
        query
    )  # parameter NAMES only: a failure never prints a value (an id_token_hint would be a token)
    assert names == ["client_id", "post_logout_redirect_uri"], f"logout parameters: {names}"
    assert query["client_id"] == [PORTAL_CLIENT] and query["post_logout_redirect_uri"] == [f"{PORTAL}/"]
    confirm = person.page.get_by_role("button", name=re.compile(r"^log ?out$", re.IGNORECASE))
    confirm.wait_for(timeout=STEP_MS)  # Keycloak's own confirmation page: there was no id_token_hint

    # 1. The tab ended its session BEFORE the browser left for Keycloak: the portal page itself showed its
    #    signing-out state (no account data) before the logout request started.
    first = next(
        (w for w in witnessed if w["event"] == "heading" and w["heading"] == "Signing you out"), None
    )
    assert first is not None, "the portal page never reported its signing-out state"
    assert wallet.employee.email not in first["text"]
    started_at = leaving.value.timing["startTime"]
    reported_first = started_at > 0 and first["at"] <= started_at
    assert reported_first, "the signing-out state must be shown before the logout request starts"
    #    ... and the tokens were removed before it left: when the page began to leave, the marker transaction was
    #    already gone - deleted by discardSignIn(), which removes the tokens first.
    leaving_page = next((w for w in witnessed if w["event"] == "beforeunload"), None)
    assert leaving_page is not None, "the portal page never reported that it was leaving"
    assert leaving_page["markerPresent"] is False, (
        "an OIDC transaction key outlived the page: discardSignIn() unfinished"
    )
    cleared_before_request = leaving_page["at"] <= started_at
    assert cleared_before_request, "the page must have finished clearing before the logout request starts"
    assert discard_sign_in_removes_tokens_before_transaction_keys(), (
        "discardSignIn() no longer removes tokens first"
    )
    # 2-3. The logout address was checked first, above: no id_token_hint (the library adds one whenever it still holds
    #      an ID token). And no token anywhere - not in that address, nor in any other request, page or storage:
    still_held = [person.issued(kind)[0] == value for kind, value in old.items()]
    assert still_held == [True, True, True], "the captured tokens must survive the logout navigation"
    assert person.leaks(person.secrets()) == []
    assert (
        person.leaks(old_tokens) == []
    )  # explicitly the signed-out session's tokens: not in the logout URL, etc.
    assert person.api_calls() == [(*ME, 200), (*SYNC, 200)]  # nothing used the session after the click

    # 4. Keycloak returns to the registered, safe address: the portal's start page.
    confirm.click(timeout=STEP_MS)
    person.page.wait_for_url(f"{PORTAL}/", timeout=STEP_MS)
    person.button("Sign in with your passkey").wait_for(timeout=STEP_MS)
    assert person.browser_state()["sessionStorage"] == []  # the tab's OIDC transactions were discarded too

    # 5. Protected pages are closed afterwards ...
    person.open("/account")
    person.expect_heading(SIGNED_OUT_HEADING, timeout=STEP_MS)
    assert person.api_calls() == [(*ME, 200), (*SYNC, 200)]
    # ... and Keycloak's own session is over too: the person has exactly one Keycloak session fewer (read from the
    # temporary realm's admin API - a new sign-in needs the passkey anyway because of the organization scope, so
    # the passkey prompt alone would prove nothing).
    sessions_after = len(realm.api.get(f"/users/{wallet.employee.keycloak_user_id}/sessions"))
    assert sessions_after == sessions_before - 1
    person.open("/")
    person.click("Sign in with your passkey")
    person.page.locator("#authenticateWebAuthnButton").click(timeout=STEP_MS)
    person.page.wait_for_url(lambda url: url.startswith(PORTAL), timeout=STEP_MS)
    person.expect_heading(ACCOUNT_HEADING, timeout=STEP_MS)
    person.page.get_by_text(wallet.employee.email, exact=True).wait_for(timeout=STEP_MS)
    wait_for_passkeys(person)
    # Every authenticated request since the sign-out carried the NEW access token - never the old one. (Compared
    # test-side; no token is printed.)
    new_token = person.issued("access_token")[
        -1
    ]  # from the new sign-in (this page still holds that response)
    old_token = old["access_token"]
    fresh = (
        isinstance(new_token, str) and len(new_token) > 20 and new_token != old_token
    )  # compared, never printed
    assert fresh, "the new sign-in must have issued a new access token"
    since_sign_out = [
        s.headers.get("authorization")
        for s in person.sent[sent_before_sign_out:]
        if origin(s.url) == API and s.method in ("GET", "POST")
    ]
    carried_new = [header == f"Bearer {new_token}" for header in since_sign_out]
    carried_old = [header == f"Bearer {old_token}" for header in since_sign_out]
    assert carried_new == [True, True], (
        "exactly two API requests (/me, then the passkeys card) since the sign-out, with the new access token"
    )
    assert not any(carried_old), "the old access token was used after the sign-out"
    assert_clean_browser(person)


def test_back_after_sign_out_never_shows_the_account_or_uses_the_old_session(
    signed_in_employee, wallet
) -> None:
    """Step 3.9: after signing out, the browser's Back button walks through the history (Keycloak's logout page, then
    the account page). No step shows the account's data or sends anything with the old session: the tokens lived only
    in the left page's memory, and the page itself had cleared them before it left (see the sign-out test). Measured
    here: Playwright's Chromium runs without the back/forward cache, so Back is a NEW page load; a browser that
    restores the left page from that cache would show the page as it was when leaving - "Signing you out", with no
    account data and no tokens (proven by the sign-out test's in-page witness)."""
    person = signed_in_employee
    sent_before = len(person.sent)
    person.button("Sign out").click(timeout=STEP_MS)
    confirm = person.page.get_by_role("button", name=re.compile(r"^log ?out$", re.IGNORECASE))
    confirm.click(timeout=STEP_MS)
    person.page.wait_for_url(f"{PORTAL}/", timeout=STEP_MS)
    person.button("Sign in with your passkey").wait_for(timeout=STEP_MS)

    seen: list[str] = []
    for _step in range(4):  # back through Keycloak's logout page to the account page
        person.page.go_back(timeout=STEP_MS)
        person.page.wait_for_load_state("load", timeout=STEP_MS)
        url = person.page.url
        seen.append(f"{origin(url)}{urlsplit(url).path}")
        assert wallet.employee.email not in person.body_text(), f"account data shown after Back at {seen[-1]}"
        if url.startswith(f"{PORTAL}/account"):
            break
    assert seen[-1] == f"{PORTAL}/account", seen
    person.expect_heading(SIGNED_OUT_HEADING, timeout=STEP_MS)  # a new page load: no session in it
    assert person.page.get_by_text(wallet.employee.email, exact=True).count() == 0

    api_since = [s for s in person.sent[sent_before:] if origin(s.url) == API and s.method != "OPTIONS"]
    assert api_since == [], [f"{s.method} {urlsplit(s.url).path}" for s in api_since]
    grants_since = [s for s in person.sent[sent_before:] if s.url.endswith("/protocol/openid-connect/token")]
    assert grants_since == []  # and nothing was renewed
    assert person.api_calls() == [(*ME, 200), (*SYNC, 200)]  # only the signed-in page's own calls, ever
    assert_clean_browser(person)


# ------------------------------------------------------------------ K22: two tabs under refresh-token rotation


def _answer_503_once(page, url: str) -> None:
    """The next answer from `url` becomes a 503 (the real request is made; only its answer is replaced)."""

    def answer_503(route) -> None:
        response = route.fetch()
        route.fulfill(response=response, status=503, json={"detail": "Please try again in a few minutes."})

    page.route(url, answer_503, times=1)


def _give_the_tab_the_passkey(person: PortalPerson, page) -> tuple:
    """Virtual authenticators belong to ONE tab (a DevTools target), not to the browser: the second tab gets its own,
    holding a copy of the person's passkey - as a phone or security key would serve every tab."""
    cdp = person.context.new_cdp_session(page)
    cdp.send("WebAuthn.enable", {"enableUI": False})
    options = {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
               "isUserVerified": True, "automaticPresenceSimulation": True}  # fmt: skip
    authenticator = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": options})["authenticatorId"]
    (credential,) = person.credentials()
    keep = ("credentialId", "isResidentCredential", "rpId", "privateKey", "userHandle", "signCount")
    cdp.send(
        "WebAuthn.addCredential",
        {"authenticatorId": authenticator, "credential": {k: credential[k] for k in keep}},
    )
    return cdp, authenticator


def _keep_the_newest_counter(person: PortalPerson, cdp, authenticator: str) -> None:
    """If the second tab signed with the passkey, its signature counter is now ahead of the first tab's copy: put the
    newer copy into the first tab, so the next test's authenticator is as up to date as Keycloak."""
    (theirs,) = cdp.send("WebAuthn.getCredentials", {"authenticatorId": authenticator})["credentials"]
    (mine,) = person.credentials()
    if theirs["signCount"] > mine["signCount"]:
        person.cdp.send(
            "WebAuthn.removeCredential",
            {"authenticatorId": person.authenticator, "credentialId": mine["credentialId"]},
        )
        person.import_credential(theirs)


def _sign_in_in_tab(page) -> bool:
    """The start page's button in another tab of the same browser, as sign_in_with_portal_button() does it: either
    Keycloak's own session sends the browser straight back, or its passkey page appears and is answered. Returns
    whether Keycloak asked for the passkey."""
    page.goto(f"{PORTAL}/")
    page.get_by_role("button", name="Sign in with your passkey", exact=True).click(timeout=STEP_MS)
    page.wait_for_url(lambda url: url != f"{PORTAL}/", timeout=STEP_MS)
    if not page.url.startswith(KEYCLOAK):
        return False
    page.locator("#authenticateWebAuthnButton").click(timeout=STEP_MS)
    page.wait_for_url(lambda url: url.startswith(PORTAL), timeout=STEP_MS)
    return True


def _grants(requests: list) -> list[str]:
    return [
        (parse_qs(r.post_data or "").get("grant_type") or ["?"])[0]
        for r in requests
        if r.method == "POST" and r.url.endswith("/protocol/openid-connect/token")
    ]


def test_two_tabs_share_one_keycloak_session_rotate_separately_and_a_replay_ends_both(
    employee_browser, wallet, realm
) -> None:
    """K22, measured (step 3.9) on the temporary realm (the dev realm's settings: revokeRefreshToken=true,
    refreshTokenMaxReuse=0, organizations on), Keycloak 26.8.1:
    * Because the portal asks for the `organization` scope, Keycloak does not answer a new sign-in silently from its
      session (scope `openid` alone is answered silently): the second tab also runs a passkey ceremony.
    * That ceremony re-authenticates within the browser's EXISTING Keycloak session: both tabs share one session.
    * Each code exchange starts its OWN refresh-token chain: the tabs renew independently, neither ends the other.
    * Reuse detection: a refresh token presented a second time is refused - and from then on Keycloak refuses every
      refresh token of that client in the session (the other tab's too). The portal fails safe: "Your session has
      ended", nothing sent to the API with the dead session. (The user session record itself remains.)"""
    first = employee_browser
    user_id = wallet.employee.keycloak_user_id
    sync_url = f"{API}/api/v1/me/passkeys/sync"

    def keycloak_sessions() -> int:
        return len(realm.api.get(f"/users/{user_id}/sessions"))

    def token_statuses(answers: list) -> list[int]:
        return [r.status for r in answers if r.url.endswith("/protocol/openid-connect/token")]

    def refresh_test_side(refresh_token: str) -> tuple[int, str | None]:
        answer = httpx.post(
            f"{KEYCLOAK}/realms/{realm.name}/protocol/openid-connect/token",
            data={"grant_type": "refresh_token", "client_id": PORTAL_CLIENT, "refresh_token": refresh_token},
            timeout=20,
            trust_env=False,
        )
        return answer.status_code, answer.json().get("error")

    sessions_before = keycloak_sessions()
    first.context.clock.install()  # the real time, flowing - but now the test can move the browser's clock
    _unavailable_once(first)
    _answer_503_once(first.page, sync_url)  # so tab 1 has a "Try again" of its own (the passkeys card's)
    sign_in_from_start_page(first)
    first.page.get_by_role("alert").get_by_text("AccessHub can't be reached right now").wait_for()

    second = first.context.new_page()  # a second tab of the SAME browser: shared cookies, its own memory
    second_requests: list = []
    second.on("request", lambda request: second_requests.append(request))  # a function
    second_answers: list = []
    second_tokens: list[dict] = []  # Keycloak's token answers to tab 2, read as they arrive (test-side only)

    def on_second_response(response) -> None:
        second_answers.append(response)
        if response.url.endswith("/protocol/openid-connect/token") and response.status == 200:
            second_tokens.append(response.json())

    second.on("response", on_second_response)
    _answer_503_once(second, f"{API}/api/v1/me")
    cdp, authenticator = _give_the_tab_the_passkey(first, second)
    try:
        asked = _sign_in_in_tab(second)
    finally:
        _keep_the_newest_counter(first, cdp, authenticator)
    second.get_by_role("alert").get_by_text("AccessHub can't be reached right now").wait_for(timeout=STEP_MS)
    assert asked, (
        "measured: with the organization scope Keycloak runs a passkey ceremony in the second tab too"
    )
    assert _grants(second_requests) == ["authorization_code"]  # its own code exchange
    assert keycloak_sessions() == sessions_before + 1  # both tabs share ONE Keycloak session

    # 1. Both tabs renew, one after the other, each with its own chain.
    first.page.clock.fast_forward("04:50")  # both tabs' 5-minute access tokens now have 10 seconds left
    first.click("Try again")
    first.page.get_by_text(wallet.employee.email, exact=True).wait_for()
    first.page.get_by_role("alert").get_by_text("Your passkeys could not be loaded").wait_for(timeout=STEP_MS)
    second.get_by_role("button", name="Try again", exact=True).click(timeout=STEP_MS)
    second.get_by_role("list", name="Your passkeys").wait_for(timeout=STEP_MS)
    assert token_statuses(second_answers) == [200, 200]  # accepted after tab 1's renewal
    second_me = [r for r in second_requests if r.method == "GET" and r.url == f"{API}/api/v1/me"][-1]
    assert second_me.headers.get("authorization") == f"Bearer {second_tokens[-1]['access_token']}"
    own_tokens = second_tokens[-1]["access_token"] not in {t for t in first.issued("access_token") if t}
    assert own_tokens, "each tab must hold its own tokens"

    # 2. ... and tab 1 renews again after tab 2 did: still accepted - neither tab ends the other.
    _answer_503_once(first.page, sync_url)  # keep the card's "Try again" for step 4
    first.page.clock.fast_forward("04:50")
    # (The card's "could not be loaded" alert is still on screen from step 1: wait for the card's NEW request instead.)
    is_sync = lambda response: response.url == sync_url and response.request.method == "POST"  # noqa: E731
    with first.page.expect_response(is_sync, timeout=STEP_MS):
        first.click("Try again")  # the passkeys card's own button: renewal first, then the request
    assert token_statuses(first.responses) == [200, 200, 200]

    # 3. A replay: tab 2's FIRST refresh token, already used, presented again (test-side, never printed) - refused,
    #    and from now on even tab 2's CURRENT refresh token is refused.
    assert refresh_test_side(second_tokens[0]["refresh_token"]) == (400, "invalid_grant")
    assert refresh_test_side(second_tokens[-1]["refresh_token"]) == (400, "invalid_grant")

    # 4. Tab 1's next renewal is refused too: the portal ends the tab's session safely.
    first.page.clock.fast_forward("04:50")
    first.click("Try again")
    first.expect_heading("Your session has ended", timeout=STEP_MS)
    assert first.button("Sign in again").is_visible()
    assert token_statuses(first.responses) == [200, 200, 200, 400]
    assert first.api_calls() == [
        (*ME, 503),
        (*ME, 200),
        (*SYNC, 503),
        (*SYNC, 503),
    ]  # nothing after the refusal
    assert keycloak_sessions() == sessions_before + 1  # (the user session record itself remains)
    second.close()
    assert_clean_browser(first)
