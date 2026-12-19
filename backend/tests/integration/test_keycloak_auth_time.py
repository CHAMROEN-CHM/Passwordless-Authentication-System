"""Step 3.5: what Keycloak's `auth_time` really means - verified live, on a TEMPORARY realm.

Activation compares `auth_time` with the redemption time, so it must be "when the person last REALLY
authenticated", not "when this token was minted" (that is `iat`). This proves it on Keycloak 26.8.1:
a later token from the same session keeps the original auth_time, and only a real re-authentication
moves it. The realm uses the Phase 2 control configuration (password form) ONLY to perform real logins
without an authenticator; passkey logins are exercised with a virtual authenticator in step 3.8.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.integration.test_keycloak_passkey_only import (
    CALLBACK,
    KEYCLOAK,
    PASSWORD,
    Browser,
    form_action,
    new_user,
    temporary_realm,
)

pytestmark = pytest.mark.integration


def _claims(token: str) -> dict[str, Any]:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _authorize(
    browser: Browser, realm: str, *, password: tuple[str, str] | None, **extra: str
) -> dict[str, Any]:
    """One Authorization Code + PKCE round trip; returns the ACCESS token's claims."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    response = browser.get(
        f"{KEYCLOAK}/realms/{realm}/protocol/openid-connect/auth",
        params={
            "client_id": "accesshub-portal",
            "redirect_uri": CALLBACK,
            "response_type": "code",
            "scope": "openid",
            "state": "state",
            "nonce": "nonce",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            **extra,
        },
    )
    if password is not None:  # a login form is expected: authenticate for real
        username, secret = password
        response = browser.post(form_action(response), data={"username": username, "password": secret})
    location = response.headers.get("location", "")
    assert location.startswith(CALLBACK), f"no authorization code (HTTP {response.status_code})"
    code = parse_qs(urlsplit(location).query)["code"][0]
    tokens = browser.post(
        f"{KEYCLOAK}/realms/{realm}/protocol/openid-connect/token",
        data={
            "grant_type": "authorization_code",
            "client_id": "accesshub-portal",
            "code": code,
            "redirect_uri": CALLBACK,
            "code_verifier": verifier,
        },
    ).json()
    return _claims(tokens["access_token"])


def test_auth_time_is_the_last_real_authentication_not_the_token_issue_time(master) -> None:
    with temporary_realm(master, passkey_only=False) as realm:
        user = new_user(realm.api, password=PASSWORD)["username"]
        browser = Browser()
        try:
            before_login = int(time.time())
            first = _authorize(browser, realm.name, password=(user, PASSWORD))
            time.sleep(2.2)
            from_session = _authorize(browser, realm.name, password=None)  # SSO cookie: no new authentication
            time.sleep(2.2)
            reauthenticated = _authorize(browser, realm.name, password=(user, PASSWORD), max_age="0")
        finally:
            browser.close()

    assert "auth_time" in first and "auth_time" in from_session and "auth_time" in reauthenticated
    assert before_login - 1 <= first["auth_time"] <= first["iat"]  # set by the real login
    assert from_session["iat"] > first["iat"]  # a NEW token ...
    assert from_session["auth_time"] == first["auth_time"]  # ... keeps the ORIGINAL authentication time
    assert reauthenticated["auth_time"] > first["auth_time"]  # only a real re-authentication moves it
