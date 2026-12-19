"""Phase 3.8a end-to-end helpers: a REAL browser (Playwright's pinned Chromium) with Chrome's virtual WebAuthn
authenticator (DevTools protocol), against the REAL Keycloak (a temporary realm) and a REAL API process.

Nothing here fakes a WebAuthn ceremony: the browser runs navigator.credentials.create()/get() on Keycloak's own
pages, and the virtual authenticator signs Keycloak's challenge with its own private key - as a passkey would.
What a virtual authenticator can NOT prove is the quality of a real device's fingerprint/face/PIN check: its
"user verified" flag is simply a setting here (we test that Keycloak DEMANDS it, not that a sensor is good).

Verified on Keycloak 26.8.1 before writing these helpers (K18-K20 in docs/phase-3-design.md):
* the set-up link shows "Click here to proceed", then a Register button, then a label prompt, and ends on
  "Account updated" - with NO redirect and NO Keycloak login session;
* the login page offers only "Sign in with Passkey" (discoverable credential, no username);
* Keycloak redirects to the portal callback, so a small local receiver stands in for the portal (step 3.6):
  Playwright does not intercept redirected requests, and a dead port leaves Chromium on an error page.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from cryptography.hazmat.primitives.serialization import load_der_private_key

KEYCLOAK = "http://localhost:8080"  # "localhost", never 127.0.0.1: the passkey RP ID is "localhost"
PORTAL = "http://localhost:5173"
CALLBACK = f"{PORTAL}/auth/callback"  # the portal client's exact registered redirect URI
PORTAL_CLIENT = "accesshub-portal"
# e.g. userVerificationRequirement : "required" (Register page) / userVerification: "required" (login page)
WEBAUTHN_OPTION = re.compile(
    r"\b(userVerification\w*|requireResidentKey|residentKey|authenticatorAttachment)\s*[:=]\s*[\"']([^\"']*)[\"']"
)


def decode_claims(jwt: str) -> dict[str, Any]:
    """The payload of a token Keycloak just issued to us (its signature is the API's job to verify)."""
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


class CallbackReceiver:
    """Stands in for the portal's /auth/callback page: records the URL (code + state), answers 200."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5173) -> None:
        received = self.urls = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server's naming
                received.append(f"{PORTAL}{self.path}")
                body = b"<!doctype html><title>callback</title><p>callback received</p>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:  # keep codes out of the test output
                pass

        self._server = ThreadingHTTPServer((host, port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def find(self, state: str) -> str | None:
        for url in self.urls:
            if parse_qs(urlsplit(url).query).get("state") == [state]:
                return url
        return None

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@dataclass
class Tokens:
    # repr=False: a failing assertion must never print a token into test output or logs.
    access_token: str = field(repr=False)
    refresh_token: str | None = field(repr=False)
    claims: dict[str, Any] = field(default_factory=dict)


@dataclass
class Persona:
    """One person: an isolated browser context (own cookies) with its own virtual authenticator."""

    browser: Any
    realm: str
    callbacks: CallbackReceiver
    user_verified: bool = True  # a device that CAN verify the person: does this verification succeed?
    can_verify: bool = True  # False: a device with no fingerprint/face/PIN capability at all
    registration_options: dict[str, str] = field(
        default_factory=dict
    )  # what Keycloak's Register page asked for
    requests: list[tuple[str, str, bytes]] = field(
        default_factory=list
    )  # (method, url, body) the browser sent
    _pending: dict[str, tuple[str, str]] = field(default_factory=dict)  # state -> (PKCE verifier, nonce)
    labels_given: int = 0  # passkey labels this person has typed into Keycloak's prompt

    def __post_init__(self) -> None:
        self.context = self.browser.new_context()
        self.page = self.context.new_page()
        self.page.on("dialog", self._name_the_passkey)  # Keycloak asks for a label
        self.page.on("request", self._record)
        self.cdp = self.context.new_cdp_session(self.page)
        self.cdp.send("WebAuthn.enable", {"enableUI": False})
        self.authenticator = self._add_authenticator()

    def _add_authenticator(self) -> str:
        return self.cdp.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "transport": "internal",  # a platform authenticator (like Windows Hello / Touch ID)
                    "hasResidentKey": True,  # discoverable credentials (required by the realm policy)
                    "hasUserVerification": self.can_verify,
                    "isUserVerified": self.user_verified and self.can_verify,
                    "automaticPresenceSimulation": True,  # "touches" the authenticator when asked
                }
            },
        )["authenticatorId"]

    def replace_authenticator(self) -> list[dict[str, Any]]:
        """Step 3.7: switch to ANOTHER device - the current virtual authenticator (with its credentials) is removed
        and a new, empty one takes its place. Returns what the old one held (test-side only), so it can be put
        back with import_credential(). Keycloak refuses to register the same authenticator twice (policy
        AvoidSameAuthenticatorRegister), so a second passkey needs a second device - as in real life."""
        held = self.credentials()
        self.cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": self.authenticator})
        self.authenticator = self._add_authenticator()
        return held

    def _record(self, request: Any) -> None:
        self.requests.append((request.method, request.url, request.post_data_buffer or b""))

    def _name_the_passkey(self, dialog: Any) -> None:
        """Keycloak refuses a second passkey with the SAME label for one user ("Device already exists with the
        same name"), so - like a person naming a second device - later passkeys get a number."""
        self.labels_given += 1
        dialog.accept("E2E passkey" if self.labels_given == 1 else f"E2E passkey {self.labels_given}")

    # ------------------------------------------------------------------ authenticator

    def credentials(self) -> list[dict[str, Any]]:
        """What the virtual authenticator holds - INCLUDING the private key (test-side only)."""
        return self.cdp.send("WebAuthn.getCredentials", {"authenticatorId": self.authenticator})[
            "credentials"
        ]

    def set_user_verified(self, verified: bool) -> None:
        self.cdp.send(
            "WebAuthn.setUserVerified", {"authenticatorId": self.authenticator, "isUserVerified": verified}
        )

    def import_credential(self, credential: dict[str, Any]) -> None:
        """Copy someone else's passkey (private key included) into this authenticator."""
        keep = ("credentialId", "isResidentCredential", "rpId", "privateKey", "userHandle", "signCount")
        self.cdp.send(
            "WebAuthn.addCredential",
            {"authenticatorId": self.authenticator, "credential": {k: credential[k] for k in keep}},
        )

    # ------------------------------------------------------------------ Keycloak pages

    def body_text(self) -> str:
        try:
            return self.page.inner_text("body")
        except Exception:  # noqa: BLE001 - a page in the middle of navigating has no body yet
            return ""

    def wait_for_text(self, *texts: str, timeout: float = 20.0) -> str | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            body = self.body_text()
            for text in texts:
                if text in body:
                    return text
            self.page.wait_for_timeout(200)
        return None

    def register_passkey(self, setup_link: str) -> str:
        """Open Keycloak's e-mailed set-up link and run the passkey registration ceremony.

        Returns "registered", "error" (Keycloak's passkey error page), "different_user" (someone else is
        signed in in this browser) or "expired" (the link was already used, or ran out).

        Verified on 26.8.1 (K20): after a REFUSED ceremony, opening the same link again in the same browser
        retries it (Keycloak's own "Try again" button does not); after a SUCCESSFUL one the link is used up."""
        self.page.goto(setup_link)
        first = self.wait_for_text(
            "Click here to proceed", "already authenticated as different user", "Action expired"
        )
        if first != "Click here to proceed":
            return {
                "already authenticated as different user": "different_user",
                "Action expired": "expired",
            }.get(first or "", "unexpected_page")
        self.page.click("text=Click here to proceed")
        self.page.wait_for_selector("#registerWebAuthn", timeout=20_000)
        self.registration_options = self.page_options()
        self.page.click("#registerWebAuthn")  # navigator.credentials.create() -> the virtual authenticator
        outcome = self.wait_for_text("Your account has been updated", "Passkey Error")
        return {"Your account has been updated": "registered", "Passkey Error": "error"}.get(
            outcome or "", "timeout"
        )

    def page_options(self) -> dict[str, str]:
        """The WebAuthn options Keycloak's current page hands to the browser (user verification, resident key,
        attachment), read from the page itself - what the browser is really asked for."""
        return dict(WEBAUTHN_OPTION.findall(self.page.content()))

    def input_names(self) -> list[str]:
        return [i.get_attribute("name") or "" for i in self.page.query_selector_all("input")]

    def start_login(self, *, max_age: int | None = None, kc_action: str | None = None) -> str:
        """Open Keycloak's authorization endpoint as the portal will (PKCE S256, state, nonce). Returns the
        state; the verifier and nonce stay with this persona until the login completes."""
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        self._pending[state] = (verifier, nonce)
        params = {
            "client_id": PORTAL_CLIENT,
            "redirect_uri": CALLBACK,
            "response_type": "code",
            "scope": "openid organization",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if max_age is not None:
            params["max_age"] = str(max_age)
        if kc_action is not None:  # step 3.7: an application-initiated Keycloak action, e.g. adding a passkey
            params["kc_action"] = kc_action
        self.page.goto(f"{KEYCLOAK}/realms/{self.realm}/protocol/openid-connect/auth?{urlencode(params)}")
        return state

    def sign_in(
        self,
        *,
        max_age: int | None = None,
        timeout: float = 20.0,
        kc_action: str | None = None,
        before_register: Any = None,
    ) -> Tokens | None:
        """A real OIDC Authorization Code + PKCE (S256) login, exactly as the portal will do it. The state
        must come back unchanged and the code is redeemed with the verifier. None if no code arrives."""
        state = self.start_login(max_age=max_age, kc_action=kc_action)
        verifier, nonce = self._pending.pop(state)
        deadline = time.monotonic() + timeout
        clicked = registered = False
        while time.monotonic() < deadline and self.callbacks.find(state) is None:
            if kc_action and not registered and self.page.query_selector("#registerWebAuthn"):
                if before_register is not None:
                    before_register()  # e.g. switch to another device first
                self.page.click("#registerWebAuthn")  # navigator.credentials.create() - Keycloak's own page
                registered = True
            elif not clicked and self.page.query_selector("#authenticateWebAuthnButton"):
                self.page.click("#authenticateWebAuthnButton")  # navigator.credentials.get()
                clicked = True
            if clicked and "Passkey Error" in self.body_text():
                return None
            self.page.wait_for_timeout(200)
        url = self.callbacks.find(state)
        if url is None:
            return None
        query = parse_qs(urlsplit(url).query)
        assert query["state"] == [state]  # the state round-trip (CSRF protection of the login)
        response = httpx.post(
            f"{KEYCLOAK}/realms/{self.realm}/protocol/openid-connect/token",
            data={
                "grant_type": "authorization_code",
                "client_id": PORTAL_CLIENT,
                "code": query["code"][0],
                "redirect_uri": CALLBACK,
                "code_verifier": verifier,
            },
            timeout=20,
            trust_env=False,
        )
        response.raise_for_status()
        body = response.json()
        claims = decode_claims(body["access_token"])
        assert decode_claims(body["id_token"])["nonce"] == nonce  # replay protection of the ID token
        return Tokens(body["access_token"], body.get("refresh_token"), claims)

    def refresh(self, tokens: Tokens) -> Tokens:
        """A NEW access token from the refresh token - new iat, but no new authentication."""
        response = httpx.post(
            f"{KEYCLOAK}/realms/{self.realm}/protocol/openid-connect/token",
            data={
                "grant_type": "refresh_token",
                "client_id": PORTAL_CLIENT,
                "refresh_token": tokens.refresh_token,
            },
            timeout=20,
            trust_env=False,
        )
        response.raise_for_status()
        body = response.json()
        return Tokens(body["access_token"], body.get("refresh_token"), decode_claims(body["access_token"]))

    def close(self) -> None:
        self.context.close()


def private_key_variants(private_key_b64: str) -> set[str]:
    """Every textual form the virtual authenticator's private key could take if it ever leaked: the PKCS#8
    DER in base64 / base64url / hex, and the raw EC private scalar in the same encodings."""
    der = base64.b64decode(private_key_b64)
    scalar = load_der_private_key(der, password=None).private_numbers().private_value.to_bytes(32, "big")
    variants: set[str] = set()
    for raw in (der, scalar):
        variants |= {
            base64.b64encode(raw).decode(),
            base64.urlsafe_b64encode(raw).decode().rstrip("="),
            raw.hex(),
        }
    return variants
