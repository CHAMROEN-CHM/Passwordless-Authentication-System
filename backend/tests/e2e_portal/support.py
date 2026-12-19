"""Phase 3.8b helpers: drive and inspect the REAL AccessHub portal (a production build) in Playwright's Chromium.

Built on Phase 3.8a's `Persona` (tests/e2e/support.py): the same isolated browser context and the same virtual
WebAuthn authenticator, so passkeys are created and used by Keycloak's own pages exactly as in 3.8a. What is new is
the portal: these helpers click its buttons, and record everything the browser really did - requests (with headers
and the page that sent them), responses, console output - plus what the portal left in the browser (storage,
cookies, IndexedDB, Cache API).

Secrets never reach the test output: tokens are read (test-side only) from Keycloak's token responses and are only
ever COMPARED; a check returns the NAMES of the places where something leaked, never a value.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect

from tests.e2e.support import CALLBACK, KEYCLOAK, PORTAL, Persona

API = "http://127.0.0.1:8011"  # the 3.8a test API (tests/e2e/conftest.py)
ALLOWED_ORIGINS = frozenset({PORTAL, API, KEYCLOAK})
UI_TIMEOUT_MS = 30_000


def origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


class RequestLog:
    """Finds Keycloak's redirect to the portal callback in a persona's OWN request log.

    3.8a used a small receiver on port 5173; here 5173 is the real portal. For people who are NOT signing in to the
    portal (HR, whose tokens the test needs for the API), the portal refuses the callback - it has no matching
    transaction - and never redeems the code, so the test can redeem it with its own PKCE verifier."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, bytes]] = []

    def find(self, state: str) -> str | None:
        for _method, url, _body in self.requests:
            if url.startswith(f"{CALLBACK}?") and parse_qs(urlsplit(url).query).get("state") == [state]:
                return url
        return None


@dataclass
class Sent:
    method: str
    url: str
    headers: dict[str, str] = field(repr=False)
    body: bytes = field(repr=False)
    page_url: str  # the page that sent it (for a navigation: the page being left)
    resource_type: str
    request: Any = field(
        repr=False
    )  # Playwright's Request, for the headers that really went out (all_headers)


@dataclass
class PortalPerson(Persona):
    """A person using the portal in their own browser context, with their own virtual authenticator."""

    sent: list[Sent] = field(default_factory=list, repr=False)
    responses: list[Any] = field(default_factory=list, repr=False)
    # Step 3.9: the body of every successful answer from Keycloak's token endpoint, read the moment it arrives (None if
    # it could not be read). Chromium drops a page's response bodies once the browser navigates away, so reading them
    # later (e.g. after a sign-out) would silently compare nothing. Test-side only; never printed.
    token_bodies: list[dict[str, Any] | None] = field(default_factory=list, repr=False)
    console: list[tuple[str, str, str]] = field(default_factory=list, repr=False)  # (type, text, page url)
    page_errors: list[str] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        super().__post_init__()  # context, page, virtual authenticator, request recording (self._record)
        if isinstance(self.callbacks, RequestLog):
            self.callbacks.requests = self.requests  # the same list object: the log IS the callback receiver
        self.page.on("response", self._on_response)
        self.page.on(
            "console", lambda message: self.console.append((message.type, message.text, self.page.url))
        )
        self.page.on("pageerror", lambda error: self.page_errors.append(str(error)))

    def _on_response(self, response: Any) -> None:
        self.responses.append(response)
        if response.url.endswith("/protocol/openid-connect/token") and response.status == 200:
            try:
                body = response.json()
            except Exception:  # noqa: BLE001 - recorded as unreadable; tests that need it then fail visibly
                body = None
            self.token_bodies.append(body if isinstance(body, dict) else None)

    def _record(self, request: Any) -> None:
        super()._record(request)
        try:
            page_url = request.frame.url
        except Exception:  # noqa: BLE001 - a request without a frame (none expected)
            page_url = ""
        self.sent.append(
            Sent(request.method, request.url, dict(request.headers), request.post_data_buffer or b"", page_url,
                 request.resource_type, request)
        )  # fmt: skip

    # ------------------------------------------------------------------ the portal's own screens

    def open(self, path: str) -> None:
        self.page.goto(f"{PORTAL}{path}")

    def heading(self) -> Any:
        return self.page.get_by_role("heading", level=1)

    def expect_heading(self, text: str, timeout: int = UI_TIMEOUT_MS) -> None:
        expect(self.heading()).to_have_text(text, timeout=timeout)

    def button(self, name: str) -> Any:
        return self.page.get_by_role("button", name=name, exact=True)

    def click(self, name: str) -> None:
        self.button(name).click(timeout=UI_TIMEOUT_MS)

    def fresh_load(self, url: str) -> None:
        """A NEW page load of `url`, as following a link from elsewhere does. (A tab already on the same path would
        only jump to a new #fragment - same page, no load - which no real link click from outside does.)"""
        self.page.goto("about:blank")
        self.page.goto(url)

    def sign_in_with_portal_button(self, name: str, *, passkey: bool = True) -> None:
        """Click one of the portal's sign-in buttons and follow the browser: either Keycloak shows its passkey page
        (then the passkey is used, unless `passkey=False`), or Keycloak's own session is still open and it sends the
        browser straight back to the portal's callback. Returns once the browser is back on the portal (the caller
        then waits for the page the portal shows)."""
        before = self.page.url
        self.click(name)
        self.page.wait_for_url(lambda url: url != before, timeout=UI_TIMEOUT_MS)  # left the page it was on
        if self.page.url.startswith(KEYCLOAK) and passkey:
            self.page.locator("#authenticateWebAuthnButton").click(timeout=UI_TIMEOUT_MS)
            self.page.wait_for_url(lambda url: url.startswith(PORTAL), timeout=UI_TIMEOUT_MS)

    # ------------------------------------------------------------------ what the browser did

    def api_calls(self) -> list[tuple[str, str, int]]:
        """(method, path, status) of every AccessHub API request that got an answer, in order (no preflights)."""
        return [
            (r.request.method, urlsplit(r.url).path, r.status)
            for r in self.responses
            if origin(r.url) == API and r.request.method != "OPTIONS"
        ]

    def token_grants(self) -> list[str]:
        """grant_type of every request to Keycloak's token endpoint, in order."""
        return [
            (parse_qs(s.body.decode("utf-8", "replace")).get("grant_type") or ["?"])[0]
            for s in self.sent
            if s.method == "POST" and s.url.endswith("/protocol/openid-connect/token")
        ]

    def issued(self, kind: str) -> list[str | None]:
        """The `kind` tokens ("access_token", "refresh_token", ...) Keycloak sent this browser, in order - captured as
        the answers arrived - for test-side comparisons only."""
        return [(body or {}).get(kind) for body in self.token_bodies]

    def index_of(self, predicate: Any) -> int:
        for i, s in enumerate(self.sent):
            if predicate(s):
                return i
        return -1

    def secrets(self) -> dict[str, str]:
        """Every token Keycloak handed to this browser, plus every authorization code, read test-side from the
        network - labelled, so a check can say WHICH kind leaked without printing it."""
        found: dict[str, str] = {}
        for i, captured in enumerate(self.token_bodies):
            body = captured or {}
            for kind in ("access_token", "refresh_token", "id_token"):
                if isinstance(body.get(kind), str) and len(body[kind]) > 20:
                    found[f"{kind} #{i}"] = body[kind]
        for s in self.sent:
            if s.url.startswith(f"{CALLBACK}?"):
                for code in parse_qs(urlsplit(s.url).query).get("code", []):
                    found[f"authorization code ({len(found)})"] = code
        return found

    def browser_state(self) -> dict[str, Any]:
        """What the CURRENT portal page left in the browser."""
        return self.page.evaluate(
            """async () => ({
                localStorage: Object.entries(localStorage),
                sessionStorage: Object.entries(sessionStorage),
                indexedDB: (await indexedDB.databases()).map((db) => db.name),
                caches: await caches.keys(),
                href: location.href,
                documentCookie: document.cookie,
            })"""
        )

    def leaks(self, secrets: dict[str, str], *, allow_code_in_callback: bool = True) -> list[str]:
        """Where any secret appears - as "<label> in <place>", never the value. Places: browser storage,
        cookies, IndexedDB/Cache names, the address, the page, console output and page errors, every request URL
        (except the authorization code in Keycloak's redirect to the callback, where it belongs), and every request
        BODY or HEADER sent anywhere except Keycloak's token endpoint (code exchange, refresh) and the AccessHub API's
        Authorization header."""
        state = self.browser_state() if self.page.url.startswith(PORTAL) else {}
        places: dict[str, str] = {
            "localStorage": repr(state.get("localStorage")),
            "sessionStorage": repr(state.get("sessionStorage")),
            "document.cookie": str(state.get("documentCookie")),
            "IndexedDB": repr(state.get("indexedDB")),
            "Cache API": repr(state.get("caches")),
            "cookies": repr([(c["name"], c["value"]) for c in self.context.cookies()]),
            "address": self.page.url,
            "page": self.page.content() if self.page.url.startswith(PORTAL) else "",
            "console": "\n".join(text for _type, text, _url in self.console),
            "page errors": "\n".join(self.page_errors),
        }
        for i, s in enumerate(self.sent):
            url = s.url
            if allow_code_in_callback and url.startswith(f"{CALLBACK}?"):
                url = re.sub(r"([?&])code=[^&]*", r"\1code=<allowed>", url)
            places[f"request URL #{i}"] = url
            if not (s.method == "POST" and s.url.endswith("/protocol/openid-connect/token")):
                places[f"request body #{i} ({origin(s.url)})"] = s.body.decode("utf-8", "replace")
                headers = {
                    k: v for k, v in s.headers.items() if not (k == "authorization" and origin(s.url) == API)
                }
                places[f"request headers #{i} ({origin(s.url)})"] = repr(headers)
        return [
            f"{label} in {place}"
            for label, value in secrets.items()
            for place, text in places.items()
            if value in text
        ]

    def foreign_requests(self) -> list[str]:
        """Origins this browser contacted other than the portal, the test API and the test Keycloak."""
        return sorted(
            {
                origin(s.url)
                for s in self.sent
                if s.url.startswith("http") and origin(s.url) not in ALLOWED_ORIGINS
            }
        )

    def referrers_from_portal(self) -> list[str]:
        """Requests sent BY a portal page that carried a Referer header (the portal sends none) - judged on the
        headers that really went out (`all_headers()`, from the network layer), not Chromium's provisional ones:
        measured on this build, the provisional headers of the portal's own crossorigin script and stylesheet show an
        EMPTY "referer", while the headers actually sent contain none. Each entry names the request and the Referer by
        origin and path only (a query string is never shown)."""
        found = []
        for s in self.sent:
            if not s.page_url.startswith(PORTAL):
                continue
            try:
                sent_headers = s.request.all_headers()
            except Exception:  # noqa: BLE001 - no network record (e.g. aborted): fall back to the provisional headers
                sent_headers = s.headers
            value = sent_headers.get("referer")
            if value:  # present AND non-empty
                referer = urlsplit(value)
                found.append(
                    f"{s.method} {origin(s.url)}{urlsplit(s.url).path} ({s.resource_type})"
                    f" <- Referer {referer.scheme}://{referer.netloc}{referer.path}"
                )
        return found

    def bearer_outside_api(self) -> list[str]:
        """Requests that carried an Authorization header to anything but the AccessHub API."""
        return [
            f"{s.method} {origin(s.url)}"
            for s in self.sent
            if "authorization" in s.headers and origin(s.url) != API
        ]

    def portal_console_problems(self) -> list[str]:
        """CSP violations and uncaught errors on portal pages (expected HTTP 4xx/5xx 'Failed to load resource'
        lines are not problems: the tests cause them on purpose)."""
        problems = [
            text
            for kind, text, url in self.console
            if url.startswith(PORTAL) and ("Content Security Policy" in text or "Refused to" in text)
        ]
        return problems + [f"page error: {e.splitlines()[0][:120]}" for e in self.page_errors]


# ------------------------------------------------------------------ shared checks

REDEEM = ("POST", "/api/v1/invitations/redeem")
ME = ("GET", "/api/v1/me")
ACTIVATION = ("POST", "/api/v1/activation")
# Step 3.7: the account page's passkeys card, once the account shows.
SYNC = ("POST", "/api/v1/me/passkeys/sync")


def is_token_request(sent: Sent) -> bool:
    return sent.method == "POST" and sent.url.endswith("/protocol/openid-connect/token")


def is_jwks_request(sent: Sent) -> bool:
    return sent.url.endswith("/protocol/openid-connect/certs")


def is_me_request(sent: Sent) -> bool:
    return sent.method == "GET" and sent.url == f"{API}/api/v1/me"


def assert_clean_browser(person: PortalPerson) -> None:
    """Section F, on whatever portal page the person is on now: no token persisted, leaked or sent anywhere it does
    not belong; only OIDC transaction keys in sessionStorage; nothing in localStorage, IndexedDB, the Cache API or
    portal cookies; no request to any other origin; no Referer from portal pages; no bearer token outside the API;
    no CSP violation or uncaught error on portal pages."""
    # (This module is not rewritten by pytest, so each message says what was found - names and places only, never a
    # stored value or a token.)
    assert person.page.url.startswith(PORTAL), "inspect the browser from a portal page"
    leaked = person.leaks(person.secrets())
    assert leaked == [], leaked
    state = person.browser_state()
    assert state["localStorage"] == [], [key for key, _value in state["localStorage"]]
    other_keys = [key for key, _value in state["sessionStorage"] if not key.startswith("oidc.")]
    assert other_keys == [], other_keys
    stores = {
        "indexedDB": state["indexedDB"],
        "caches": state["caches"],
        "cookie": state["documentCookie"] != "",
    }
    assert stores == {"indexedDB": [], "caches": [], "cookie": False}, stores
    # Cookies are per host, not per port: Keycloak's own cookies (path /realms/...) are visible here. The portal
    # sets none.
    portal_cookies = [c["name"] for c in person.context.cookies() if not c["path"].startswith("/realms/")]
    assert portal_cookies == [], portal_cookies
    for check in (person.foreign_requests, person.referrers_from_portal, person.bearer_outside_api,
                  person.portal_console_problems):  # fmt: skip
        found = check()
        assert found == [], f"{check.__name__}: {found}"


def wait_for(condition: Any, timeout: float = 20.0, interval: float = 0.2) -> Any:
    """Polls a TEST-side condition (database, Mailpit) - never used for browser waits (Playwright waits there)."""
    deadline = time.monotonic() + timeout
    while True:
        value = condition()
        if value or time.monotonic() > deadline:
            return value
        time.sleep(interval)
