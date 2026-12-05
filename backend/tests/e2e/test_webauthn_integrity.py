"""Step 3.9: what Keycloak itself enforces on a passkey sign-in - proved against the REAL Keycloak (a temporary realm,
Phase 3.8a infrastructure and rules) by changing the browser's assertion IN FLIGHT.

AccessHub never sees a passkey assertion: Keycloak verifies it. These tests show which checks Keycloak really makes.
The browser's answer to Keycloak's passkey page (the form fields clientDataJSON, authenticatorData, signature,
credentialId, userHandle) is rewritten by a Playwright route before it reaches Keycloak. Because the virtual
authenticator hands the TEST its private key, the test can also send assertions that are VALIDLY SIGNED but wrong -
so a refusal is the result of the one thing that was changed, not of a broken signature:

* control: re-signed by the test with nothing changed -> ACCEPTED (proves the re-signing is correct);
* a changed signature, a replayed earlier assertion, another challenge, another origin, the user-verification flag
  cleared, and a signature counter that did not increase -> each REFUSED with Keycloak's own reason on its error page
  (measured in step 3.9: "signature verification failed", "challenge mismatch or expired", "origin mismatch", "User
  verification is required"; the counter case only gets the generic "authentication result is invalid"), no
  authorization code, and one LOGIN_ERROR event (`invalid_user_credentials`) for the realm;
* measured, and pinned: a refused assertion is NOT counted by brute-force protection (Keycloak identifies the user
  only from a VALID assertion), and its event carries no user;
* afterwards the genuine passkey still signs in (nothing else changed).

The brute-force record of this one test user is reset after each attempt anyway (temporary realm only). Nothing
secret is printed: outcomes are compared as names and Keycloak's fixed messages.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
from collections.abc import Callable
from urllib.parse import parse_qsl, urlencode

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_private_key

from tests.e2e.test_passkey_onboarding import onboard

pytestmark = pytest.mark.e2e

FIELDS = ["authenticatorData", "clientDataJSON", "credentialId", "signature", "userHandle"]
# Keycloak's passkey error page: "Passkey Error", the field label "Email", the reason, then "Try again".
KEYCLOAK_REASON = re.compile(r"Passkey Error (?:Email )?(?P<reason>.+?) Try again")
USER_PRESENT, USER_VERIFIED = 0x01, 0x04


def b64u_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def counter_of(auth_data: bytes) -> int:
    return int.from_bytes(auth_data[33:37], "big")


def with_counter(auth_data: bytes, counter: int) -> bytes:
    return auth_data[:33] + counter.to_bytes(4, "big") + auth_data[37:]


class Signer:
    """Signs WebAuthn assertions with the passkey's own private key (read from the virtual authenticator, test-side
    only): signature = ECDSA-P256-SHA256(authenticatorData || SHA-256(clientDataJSON))."""

    def __init__(self, private_key_pkcs8_b64: str) -> None:
        self._key = load_der_private_key(base64.b64decode(private_key_pkcs8_b64), password=None)

    def resign(
        self, fields: dict[str, str], *, client_data: dict | None = None, auth_data: bytes | None = None
    ) -> dict[str, str]:
        data = (
            json.dumps(client_data, separators=(",", ":")).encode()
            if client_data is not None
            else b64u_decode(fields["clientDataJSON"])
        )
        authenticator = auth_data if auth_data is not None else b64u_decode(fields["authenticatorData"])
        signature = self._key.sign(authenticator + hashlib.sha256(data).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            **fields,
            "clientDataJSON": b64u(data),
            "authenticatorData": b64u(authenticator),
            "signature": b64u(signature),
        }


def client_data(fields: dict[str, str]) -> dict:
    return json.loads(b64u_decode(fields["clientDataJSON"]))


def sign_in_with(persona, change: Callable[[dict[str, str]], dict[str, str]] | None) -> tuple[bool, dict]:
    """One OIDC sign-in in which Keycloak's passkey form is rewritten by `change` on its way to Keycloak. Returns
    (a code arrived and was redeemed, the fields the browser really produced)."""
    produced: dict[str, str] = {}

    def rewrite(route) -> None:
        request = route.request
        if request.method != "POST":
            route.continue_()
            return
        form = dict(parse_qsl(request.post_data or "", keep_blank_values=True))
        if not set(FIELDS) <= set(form):
            route.continue_()  # not the passkey answer (no other POST is expected here)
            return
        produced.update(form)
        route.continue_(post_data=urlencode(change(dict(form)) if change else form))

    persona.page.route("**/login-actions/authenticate*", rewrite)
    try:
        tokens = persona.sign_in(timeout=15)
    finally:
        persona.page.unroute("**/login-actions/authenticate*")
    return tokens is not None, produced


def latest_event_time(realm) -> int:
    return max((e.get("time", 0) for e in realm.api.get("/events", max="1000")), default=0)


def login_errors_since(realm, since: int) -> list[str]:
    """The error codes of the realm's LOGIN_ERROR events after `since` (codes only - never details or ids)."""
    return sorted(e.get("error", "?") for e in realm.api.get("/events", type="LOGIN_ERROR", max="1000")
                  if e.get("time", 0) > since)  # fmt: skip


def test_keycloak_refuses_every_tampered_or_replayed_passkey_assertion(
    api, acme, mailpit, database, personas, realm
) -> None:
    employee, persona, _tokens = onboard(api, acme, mailpit, database, personas, "integrity")
    user_id = employee.keycloak_user_id
    (credential,) = persona.credentials()
    signer = Signer(credential["privateKey"])
    brute_force = f"/attack-detection/brute-force/users/{user_id}"

    accepted, genuine = sign_in_with(persona, None)
    assert accepted, "a genuine passkey sign-in must work"
    assert set(FIELDS) <= set(genuine), sorted(genuine)  # field NAMES only
    flags = b64u_decode(genuine["authenticatorData"])[32]
    assert flags & USER_PRESENT and flags & USER_VERIFIED  # the device verified the person
    assert client_data(genuine)["type"] == "webauthn.get"

    def stored_counter() -> int:
        (stored,) = [
            c for c in realm.api.get(f"/users/{user_id}/credentials") if c["type"] == "webauthn-passwordless"
        ]
        return int(json.loads(stored["credentialData"])["counter"])

    def flip_signature(fields: dict[str, str]) -> dict[str, str]:
        raw = bytearray(b64u_decode(fields["signature"]))
        raw[-1] ^= 0x01
        return {**fields, "signature": b64u(bytes(raw))}

    def other_challenge(fields: dict[str, str]) -> dict[str, str]:
        return signer.resign(
            fields, client_data={**client_data(fields), "challenge": b64u(secrets.token_bytes(32))}
        )

    def other_origin(fields: dict[str, str]) -> dict[str, str]:
        return signer.resign(fields, client_data={**client_data(fields), "origin": "http://evil.example"})

    def not_verified(fields: dict[str, str]) -> dict[str, str]:
        raw = bytearray(b64u_decode(fields["authenticatorData"]))
        raw[32] &= ~USER_VERIFIED & 0xFF
        return signer.resign(fields, auth_data=bytes(raw))

    def counter_not_increased(fields: dict[str, str]) -> dict[str, str]:
        return signer.resign(
            fields, auth_data=with_counter(b64u_decode(fields["authenticatorData"]), stored_counter())
        )

    def replay_earlier(fields: dict[str, str]) -> dict[str, str]:
        return {**fields, **{name: genuine[name] for name in FIELDS}}  # a whole, earlier, ACCEPTED assertion

    cases: list[tuple[str, Callable[[dict[str, str]], dict[str, str]]]] = [
        ("control: re-signed by the test, nothing changed", lambda fields: signer.resign(fields)),
        ("signature altered", flip_signature),
        ("an earlier accepted assertion replayed", replay_earlier),
        ("another challenge, validly signed", other_challenge),
        ("another origin, validly signed", other_origin),
        ("user verification flag cleared, validly signed", not_verified),
        ("signature counter not increased, validly signed", counter_not_increased),
    ]
    outcomes: dict[str, tuple] = {}
    for name, change in cases:
        since = latest_event_time(realm)
        accepted, produced = sign_in_with(persona, change)
        assert set(FIELDS) <= set(produced), f"{name}: the passkey form never reached the rewrite"
        reason = KEYCLOAK_REASON.search(" ".join(persona.body_text().split())) if not accepted else None
        failures = realm.api.get(brute_force).get("numFailures", 0)
        outcomes[name] = (
            ("accepted",)
            if accepted
            else (
                "refused",
                reason.group("reason") if reason else "?",
                login_errors_since(realm, since),
                failures,
            )
        )
        realm.api.request(
            "DELETE", brute_force
        )  # temporary realm, this test user only (defensive; measured 0)

    def refused(reason: str) -> tuple:
        # Keycloak's own page text, one LOGIN_ERROR event for the realm, and - measured - no brute-force failure:
        # the user is identified only by a VALID assertion, so a refused one is not counted against anyone.
        return ("refused", reason, ["invalid_user_credentials"], 0)

    assert outcomes == {
        "control: re-signed by the test, nothing changed": ("accepted",),
        "signature altered": refused("Passkey signature verification failed."),
        "an earlier accepted assertion replayed": refused("Passkey challenge mismatch or expired."),
        "another challenge, validly signed": refused("Passkey challenge mismatch or expired."),
        "another origin, validly signed": refused("Passkey origin mismatch."),
        "user verification flag cleared, validly signed": refused("User verification is required."),
        # Keycloak's message is generic here; only the counter differs from the accepted control.
        "signature counter not increased, validly signed": refused(
            "Passkey authentication result is invalid."
        ),
    }

    # Nothing else was broken: the genuine passkey still signs in.
    accepted, _ = sign_in_with(persona, None)
    assert accepted
