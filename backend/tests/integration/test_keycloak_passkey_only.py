"""Phase 3.4: passkey-only login configured by scripts/keycloak_setup.py (its default since 2026-11-23).

Tested on TEMPORARY realms only: each is `aht-realm-<12 hex>`, created from the project's realm file and
deleted afterwards, even when a test fails. An auto-use guard proves that the development realm
("accesshub") and the master realm are exactly as they were before this module ran.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from tests.support.keycloak_resources import (
    MasterAdmin,
    bootstrap_admin_api,
    email_for,
    new_name,
    setup_module,
)

pytestmark = pytest.mark.integration

ks = setup_module()
KEYCLOAK = "http://localhost:8080"
CALLBACK = "http://localhost:5173/auth/callback"

# INDEPENDENT copies of the approved Phase 3.4 values (docs/phase-3-design.md, decisions of 2026-11-23).
# They are NOT read from the script: if the script changes without the design, these tests fail.
APPROVED_POLICY = {
    "webAuthnPolicyPasswordlessRpEntityName": "AccessHub",
    "webAuthnPolicyPasswordlessRpId": "localhost",
    "webAuthnPolicyPasswordlessSignatureAlgorithms": ["ES256", "RS256"],
    "webAuthnPolicyPasswordlessAttestationConveyancePreference": "none",
    "webAuthnPolicyPasswordlessAuthenticatorAttachment": "not specified",
    "webAuthnPolicyPasswordlessRequireResidentKey": "Yes",
    "webAuthnPolicyPasswordlessResidentKey": "required",
    "webAuthnPolicyPasswordlessUserVerificationRequirement": "required",
    "webAuthnPolicyPasswordlessCreateTimeout": 120,
    "webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister": True,
    "webAuthnPolicyPasswordlessAcceptableAaguids": [],
    "webAuthnPolicyPasswordlessExtraOrigins": [],
}
APPROVED_DISABLED_ACTIONS = {
    "UPDATE_PASSWORD",
    "CONFIGURE_TOTP",
    "delete_credential",
    "webauthn-register",
    "CONFIGURE_RECOVERY_AUTHN_CODES",
    "UPDATE_EMAIL",
    "delete_account",
}
APPROVED_FLOW_SHAPE = [
    (0, "auth-cookie", "ALTERNATIVE"),
    (0, "accesshub-passkey-browser-passkey", "ALTERNATIVE"),
    (1, "webauthn-authenticator-passwordless", "REQUIRED"),
]


# ------------------------------------------------------------------ helpers


def login_settings(api: Any) -> dict[str, Any]:
    """Everything Phase 3.4 could touch in a realm (used to prove 'unchanged')."""
    realm = api.get("")
    admin_cli = ks.find_client(api, "admin-cli")
    return {
        "browserFlow": realm.get("browserFlow"),
        "policy": {key: realm.get(key) for key in ks.PASSKEY_POLICY},
        "flows": sorted(flow["alias"] for flow in api.get("/authentication/flows")),
        "builtin_browser_shape": ks._flow_shape(api, "browser"),
        "actions": {
            a["alias"]: (a["enabled"], a["defaultAction"], dict(a.get("config") or {}))
            for a in api.get("/authentication/required-actions")
        },
        "default_role": sorted(
            r["name"] for r in api.get(f"/roles-by-id/{realm['defaultRole']['id']}/composites")
        ),
        "admin_cli_password_grant": admin_cli.get("directAccessGrantsEnabled") if admin_cli else None,
        "clients": sorted(c["clientId"] for c in api.get("/clients")),
    }


def unordered(value: Any) -> Any:
    """Keycloak returns sets (a client's default scopes, redirect URIs, mappers, ...) as JSON lists in no fixed
    order - it differs between two reads of an unchanged realm. Compare lists as sets (and maps by key), so
    only a real change alters a fingerprint."""
    if isinstance(value, dict):
        return {key: unordered(item) for key, item in value.items()}
    if isinstance(value, list):
        return sorted((unordered(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    return value


def full_fingerprint(api: Any) -> str:
    """A hash of the realm, the clients' settings, the required actions and every flow's executions. Flow
    steps keep their ORDER (it matters in a login flow); everything else is compared order-independently."""
    settings = {
        "realm": api.get(""),
        "clients": {
            c["clientId"]: {k: v for k, v in c.items() if k not in {"secret", "access"}}
            for c in api.get("/clients")
        },
        "actions": {a["alias"]: a for a in api.get("/authentication/required-actions")},
    }
    flows = {f["alias"]: ks._flow_shape(api, f["alias"]) for f in api.get("/authentication/flows")}
    material = json.dumps({"settings": unordered(settings), "flows": flows}, sort_keys=True)
    return hashlib.sha256(material.encode()).hexdigest()


class Browser:
    """A tiny browser for Keycloak's login pages. Keycloak marks its session cookies `Secure`; real browsers
    still send them to http://localhost (a "potentially trustworthy" origin), httpx does not - so this
    forwards them itself. Redirects are not followed, so every step can be inspected."""

    def __init__(self) -> None:
        self._http = httpx.Client(follow_redirects=False, trust_env=False, timeout=20)
        self._cookies: dict[str, str] = {}

    def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        headers = dict(kwargs.pop("headers", {}) or {})
        if self._cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._cookies.items())
        response = self._http.request(method, url, headers=headers, **kwargs)
        for name, value in response.headers.raw:
            if name.lower() == b"set-cookie":
                cookie_name, _, rest = value.decode().partition("=")
                self._cookies[cookie_name] = rest.split(";", 1)[0]
        return response

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("POST", url, **kwargs)

    def close(self) -> None:
        self._http.close()


def login_page(realm: str, client: Browser | None = None, **extra: str) -> httpx.Response:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    browser = client or Browser()
    return browser.get(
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


def input_names(page: httpx.Response) -> set[str]:
    return set(re.findall(r'<input[^>]*\bname="([^"]+)"', page.text))


def form_action(page: httpx.Response) -> str | None:
    match = re.search(r'<form[^>]*\baction="([^"]+)"', page.text)
    return match.group(1).replace("&amp;", "&") if match else None


def create_user_with_password(api: Any, password: str) -> str:
    """Only ever in a TEMPORARY realm: a user who somehow has a password."""
    name = new_name()
    api.request(
        "POST",
        "/users",
        json={
            "username": email_for(name),
            "email": email_for(name),
            "firstName": "Test",
            "lastName": "User",
            "enabled": True,
            "emailVerified": True,
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        },
    )
    return email_for(name)


def try_password_in_browser(realm: str, username: str, password: str) -> httpx.Response:
    """Do what a person with a password would do on the login page: type it into whatever form is shown."""
    browser = Browser()
    try:
        page = login_page(realm, browser)
        action = form_action(page)
        assert action, "the login page has no form at all"
        return browser.post(action, data={"username": username, "password": password})
    finally:
        browser.close()


def got_authorization_code(response: httpx.Response) -> bool:
    location = response.headers.get("location", "")
    return location.startswith(CALLBACK) and "code" in parse_qs(urlsplit(location).query)


# ------------------------------------------------------------------ fixtures


@pytest.fixture(scope="module", autouse=True)
def dev_and_master_realms_untouched(master) -> Iterator[None]:
    dev, master_realm = bootstrap_admin_api(), bootstrap_admin_api(realm="master")
    before = (login_settings(dev), login_settings(master_realm))
    yield
    assert (login_settings(dev), login_settings(master_realm)) == before, "a real realm was changed!"


@contextmanager
def temporary_realm(master: MasterAdmin, *, passkey_only: bool) -> Iterator[SimpleNamespace]:
    name = master.create_test_realm()
    try:
        api = bootstrap_admin_api(realm=name)
        secret = secrets.token_urlsafe(32)
        plan = ks.Plan(apply=True)
        ks.run(api, plan, secret, passkey_only=passkey_only)
        yield SimpleNamespace(name=name, api=api, secret=secret, changes=plan.changes)
    finally:
        master.delete_test_realm(name)


@pytest.fixture(scope="module")
def realm(master) -> Iterator[SimpleNamespace]:
    """Configured once with the full (passkey-only) setup; tests that only READ it."""
    with temporary_realm(master, passkey_only=True) as configured:
        yield configured


@pytest.fixture(scope="module")
def before_3_4(master) -> Iterator[SimpleNamespace]:
    """Phase 2 configuration only: the control that proves each check can see the old behaviour."""
    with temporary_realm(master, passkey_only=False) as baseline:
        yield baseline


@pytest.fixture
def fresh(master) -> Iterator[SimpleNamespace]:
    """A realm of its own, for tests that tamper with the configuration."""
    with temporary_realm(master, passkey_only=True) as configured:
        yield configured


def new_user(api: Any, *, password: str | None = None) -> dict[str, Any]:
    name = new_name()
    body: dict[str, Any] = {
        "username": email_for(name),
        "email": email_for(name),
        "firstName": "Test",
        "lastName": "User",
        "enabled": True,
        "emailVerified": True,
    }
    if password:
        body["credentials"] = [{"type": "password", "value": password, "temporary": False}]
    api.request("POST", "/users", json=body)
    return api.get("/users", username=email_for(name), exact="true")[0]


def effective_account_roles(api: Any, user_id: str) -> set[str]:
    account = ks.find_client(api, "account")
    return {r["name"] for r in api.get(f"/users/{user_id}/role-mappings/clients/{account['id']}/composite")}


def sign_in_with_password(realm: str, username: str, password: str) -> Browser:
    """Only possible in a realm that still has the built-in password flow (the control)."""
    browser = Browser()
    page = login_page(realm, browser)
    signed_in = browser.post(form_action(page), data={"username": username, "password": password})
    assert got_authorization_code(signed_in)
    return browser


def start_action(realm: str, browser: Browser, kc_action: str) -> httpx.Response:
    return login_page(realm, browser, kc_action=kc_action)


PASSWORD = "Correct-Horse-Battery-9!"  # noqa: S105 - test-only password inside a temporary realm


# ------------------------------------------------------------------ idempotency and safety of the script


def test_the_fingerprint_ignores_set_order_but_not_real_changes() -> None:
    """Seen live: two reads of an unchanged realm returned a client's default scopes in different orders."""

    def canonical(value: Any) -> str:
        return json.dumps(unordered(value), sort_keys=True)

    first = {"defaultClientScopes": ["service_account", "web-origins"], "attributes": {"a": "1", "b": "2"}}
    reread = {"attributes": {"b": "2", "a": "1"}, "defaultClientScopes": ["web-origins", "service_account"]}
    changed = {"defaultClientScopes": ["service_account", "roles"], "attributes": {"a": "1", "b": "2"}}

    assert canonical(first) == canonical(reread)
    assert canonical(first) != canonical(changed)
    assert canonical({"x": ["a", "a"]}) != canonical({"x": ["a"]})  # a duplicate is still a change


def test_apply_makes_exactly_the_planned_changes_and_a_second_run_none(fresh) -> None:
    expected_prefixes = [
        "passkey policy: set",
        "disable required action UPDATE_PASSWORD",
        "disable required action CONFIGURE_TOTP",
        "disable required action delete_credential",
        "disable required action webauthn-register",
        "disable required action CONFIGURE_RECOVERY_AUTHN_CODES",
        "webauthn-register-passwordless: require a login less than 300 s old",
        "remove manage-account from default-roles-",
        "disable the password grant (direct access grants) on this realm",
        "create login flow accesshub-passkey-browser",
        "bind the realm",
    ]
    for prefix in expected_prefixes:
        assert sum(c.startswith(prefix) for c in fresh.changes) == 1, prefix

    before = full_fingerprint(fresh.api)
    plan, again = ks.Plan(apply=False), ks.Plan(apply=True)
    ks.run(fresh.api, plan, fresh.secret, passkey_only=True)
    ks.run(fresh.api, again, fresh.secret, passkey_only=True)

    assert plan.changes == [] and again.changes == []  # no duplicate flows, executions or links
    assert full_fingerprint(fresh.api) == before
    assert [f["alias"] for f in fresh.api.get("/authentication/flows")].count(ks.PASSKEY_FLOW) == 1


def test_plan_mode_changes_nothing(master) -> None:
    with temporary_realm(master, passkey_only=False) as baseline:
        before = full_fingerprint(baseline.api)
        plan = ks.Plan(apply=False)

        ks.run(baseline.api, plan, baseline.secret, passkey_only=True)

        assert len(plan.changes) == 11
        assert full_fingerprint(baseline.api) == before


def test_by_default_the_setup_makes_a_realm_passkey_only(master) -> None:
    """Since the development realm was switched (2026-11-23), passkey-only is the default, not an option."""
    with temporary_realm(master, passkey_only=False) as baseline:
        plan = ks.Plan(apply=True)

        ks.run(baseline.api, plan, baseline.secret)  # no keyword: exactly what the command line does

        assert len(plan.changes) == 11
        current = baseline.api.get("")
        assert current["browserFlow"] == "accesshub-passkey-browser"
        for key, value in APPROVED_POLICY.items():
            actual = sorted(current[key]) if isinstance(current[key], list) else current[key]
            assert actual == (sorted(value) if isinstance(value, list) else value), key
        assert not {"username", "password"} & input_names(login_page(baseline.name))


def test_the_phase_2_control_mode_never_touches_login_settings(master) -> None:
    """passkey_only=False exists only to build the control realms these tests compare against."""
    with temporary_realm(master, passkey_only=False) as baseline:
        before = login_settings(baseline.api)
        plan = ks.Plan(apply=True)

        ks.run(baseline.api, plan, baseline.secret, passkey_only=False)

        assert plan.changes == []
        assert login_settings(baseline.api) == before


def test_a_hand_edited_passkey_flow_is_refused_not_overwritten(fresh) -> None:
    fresh.api.request(
        "POST",
        f"/authentication/flows/{ks.PASSKEY_SUBFLOW}/executions/execution",
        json={"provider": "auth-password-form"},  # someone sneaks a password step in
    )
    before = full_fingerprint(fresh.api)

    with pytest.raises(ks.SetupRefused, match=ks.PASSKEY_FLOW):
        ks.run(fresh.api, ks.Plan(apply=True), fresh.secret, passkey_only=True)

    assert full_fingerprint(fresh.api) == before


def test_an_unexpected_browser_binding_is_refused(fresh) -> None:
    fresh.api.request("POST", "/authentication/flows/browser/copy", json={"newName": "someone-elses-flow"})
    fresh.api.request("PUT", "", json={"browserFlow": "someone-elses-flow"})
    before = full_fingerprint(fresh.api)

    with pytest.raises(ks.SetupRefused, match="someone-elses-flow"):
        ks.run(fresh.api, ks.Plan(apply=True), fresh.secret, passkey_only=True)

    assert full_fingerprint(fresh.api) == before


# ------------------------------------------------------------------ the WebAuthn (passkey) policy


def test_passkey_policy_is_exactly_as_approved(realm) -> None:
    current = realm.api.get("")

    assert ks.PASSKEY_POLICY == APPROVED_POLICY  # the script says what the design says
    for key, value in APPROVED_POLICY.items():
        expected = sorted(value) if isinstance(value, list) else value
        actual = sorted(current[key]) if isinstance(current[key], list) else current[key]
        assert actual == expected, key
    # The security-relevant ones, spelled out:
    assert (
        current["webAuthnPolicyPasswordlessUserVerificationRequirement"] == "required"
    )  # fingerprint/face/PIN
    assert current["webAuthnPolicyPasswordlessResidentKey"] == "required"  # discoverable passkey
    assert current["webAuthnPolicyPasswordlessRequireResidentKey"] == "Yes"
    assert current["webAuthnPolicyPasswordlessRpId"] == "localhost"  # matches Keycloak's own origin
    assert current["webAuthnPolicyPasswordlessExtraOrigins"] == []  # only Keycloak's own pages
    assert current["webAuthnPolicyPasswordlessAttestationConveyancePreference"] == "none"
    assert sorted(current["webAuthnPolicyPasswordlessSignatureAlgorithms"]) == ["ES256", "RS256"]


@pytest.mark.parametrize(
    ("key", "weakened"),
    [
        ("UserVerificationRequirement", "preferred"),
        ("ResidentKey", "preferred"),
        ("RpId", ""),
        ("ExtraOrigins", ["https://evil.example"]),
    ],
)
def test_one_weakened_policy_value_is_repaired_and_nothing_else_moves(fresh, key, weakened) -> None:
    """K15: Keycloak ignores policy keys unless the RP name is in the update, and then resets every absent key
    to its default. Here ONE value is weakened while the RP name stays correct - the hardest case to repair."""
    name = f"webAuthnPolicyPasswordless{key}"
    # The whole policy is sent: the only way such a change sticks (see the docstring).
    fresh.api.request("PUT", "", json={**APPROVED_POLICY, name: weakened})
    assert fresh.api.get("")[name] == weakened  # the weakening is real

    plan = ks.Plan(apply=True)
    ks.run(fresh.api, plan, fresh.secret, passkey_only=True)

    assert plan.changes == [f"passkey policy: set {key}={APPROVED_POLICY[name]}"]
    current = fresh.api.get("")
    for policy_key, value in APPROVED_POLICY.items():
        actual = sorted(current[policy_key]) if isinstance(current[policy_key], list) else current[policy_key]
        assert actual == (sorted(value) if isinstance(value, list) else value), policy_key
    again = ks.Plan(apply=False)
    ks.run(fresh.api, again, fresh.secret, passkey_only=True)
    assert again.changes == []


# ------------------------------------------------------------------ the login flow


def test_the_passkey_flow_is_bound_and_the_builtin_flow_is_kept(realm) -> None:
    current = realm.api.get("")

    assert current["browserFlow"] == "accesshub-passkey-browser"
    assert ks._flow_shape(realm.api, "accesshub-passkey-browser") == APPROVED_FLOW_SHAPE
    builtin = [provider for _, provider, _ in ks._flow_shape(realm.api, "browser")]
    assert "auth-username-password-form" in builtin  # untouched, ready for rollback


def test_the_login_page_offers_a_passkey_and_no_password(realm, before_3_4) -> None:
    passkey_page, password_page = login_page(realm.name), login_page(before_3_4.name)

    assert passkey_page.status_code == 200
    assert {"authenticatorData", "clientDataJSON", "signature", "userHandle"} <= input_names(passkey_page)
    assert not {"password", "username"} & input_names(passkey_page)
    assert {"username", "password"} <= input_names(password_page)  # the control: the old page had both


def test_a_user_who_has_a_password_still_cannot_sign_in_with_it(realm, before_3_4) -> None:
    in_control = new_user(before_3_4.api, password=PASSWORD)["username"]
    in_realm = new_user(realm.api, password=PASSWORD)["username"]

    assert got_authorization_code(try_password_in_browser(before_3_4.name, in_control, PASSWORD))  # control
    assert not got_authorization_code(try_password_in_browser(realm.name, in_realm, PASSWORD))


def test_this_realms_admin_cli_has_no_password_grant(realm, before_3_4) -> None:
    def password_grant(target) -> httpx.Response:
        username = new_user(target.api, password=PASSWORD)["username"]
        return httpx.post(
            f"{KEYCLOAK}/realms/{target.name}/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": username,
                "password": PASSWORD,
            },
            timeout=20,
        )

    assert password_grant(before_3_4).status_code == 200  # control: the path existed
    refused = password_grant(realm)
    assert refused.status_code in (400, 401) and refused.json()["error"] == "unauthorized_client"


# ------------------------------------------------------------------ required actions


def test_required_actions_are_disabled_and_passkey_registration_needs_a_fresh_login(
    realm, before_3_4
) -> None:
    actions = {a["alias"]: a for a in realm.api.get("/authentication/required-actions")}
    control = {a["alias"]: a for a in before_3_4.api.get("/authentication/required-actions")}

    assert set(ks.DISABLED_REQUIRED_ACTIONS) == APPROVED_DISABLED_ACTIONS
    for alias in APPROVED_DISABLED_ACTIONS:
        assert (actions[alias]["enabled"], actions[alias]["defaultAction"]) == (False, False), alias
    passkey = actions["webauthn-register-passwordless"]
    assert passkey["enabled"] is True and passkey["defaultAction"] is False
    assert passkey["config"] == {"max_auth_age": "300"}
    untouched = set(actions) - APPROVED_DISABLED_ACTIONS - {"webauthn-register-passwordless"}
    for alias in untouched:  # e.g. UPDATE_PROFILE, VERIFY_EMAIL: exactly as before
        now = (actions[alias]["enabled"], actions[alias]["defaultAction"])
        assert now == (control[alias]["enabled"], control[alias]["defaultAction"]), alias


@pytest.mark.parametrize(
    "action",
    [
        "delete_credential:{credential}",
        "UPDATE_PASSWORD",
        "CONFIGURE_TOTP",
        "webauthn-register",
        "CONFIGURE_RECOVERY_AUTHN_CODES",
    ],
)
def test_a_signed_in_user_cannot_start_a_disabled_action(master, action) -> None:
    """Uses the built-in password flow ONLY to get a session; what is tested is Keycloak refusing an
    application-initiated action (kc_action=...) once the setup script has disabled it."""
    with temporary_realm(master, passkey_only=False) as target:
        user = new_user(target.api, password=PASSWORD)
        credential = target.api.get(f"/users/{user['id']}/credentials")[0]["id"]
        kc_action = action.format(credential=credential)
        browser = sign_in_with_password(target.name, user["username"], PASSWORD)
        try:
            before = start_action(target.name, browser, kc_action).headers.get("location", "")
            ks.ensure_required_actions(target.api, ks.Plan(apply=True))  # the real setup step
            after = start_action(target.name, browser, kc_action).headers.get("location", "")
        finally:
            browser.close()

        alias = kc_action.split(":", 1)[0]
        assert f"execution={alias}" in before  # control: the action really could be started
        assert after.startswith(CALLBACK) and "required-action" not in after
        assert target.api.get(f"/users/{user['id']}/credentials")[0]["id"] == credential  # nothing deleted


def test_passkey_registration_can_still_be_started(master) -> None:
    with temporary_realm(master, passkey_only=False) as target:
        user = new_user(target.api, password=PASSWORD)
        browser = sign_in_with_password(target.name, user["username"], PASSWORD)
        try:
            ks.ensure_required_actions(target.api, ks.Plan(apply=True))
            started = start_action(target.name, browser, ks.PASSKEY_REGISTRATION_ACTION)
        finally:
            browser.close()

    assert f"execution={ks.PASSKEY_REGISTRATION_ACTION}" in started.headers.get("location", "")


# ------------------------------------------------------------------ roles


def test_new_users_no_longer_get_manage_account(realm, before_3_4) -> None:
    default_role = realm.api.get("")["defaultRole"]
    composites = {r["name"] for r in realm.api.get(f"/roles-by-id/{default_role['id']}/composites")}
    account = ks.find_client(realm.api, "account")

    assert "manage-account" not in composites
    assert {"view-profile", "offline_access", "uma_authorization"} <= composites  # nothing else removed
    assert realm.api.get(f"/clients/{account['id']}/roles/manage-account")["name"] == "manage-account"  # kept
    roles = effective_account_roles(realm.api, new_user(realm.api)["id"])
    assert "view-profile" in roles and not {"manage-account", "manage-account-links"} & roles
    control = effective_account_roles(before_3_4.api, new_user(before_3_4.api)["id"])
    assert "manage-account" in control  # the control: before 3.4 every user had it


def test_the_service_account_keeps_exactly_its_admin_roles(realm) -> None:
    backend = ks.find_client(realm.api, ks.BACKEND_CLIENT)
    token = httpx.post(
        f"{KEYCLOAK}/realms/{realm.name}/protocol/openid-connect/token",
        data={"grant_type": "client_credentials"},
        auth=(ks.BACKEND_CLIENT, realm.secret),
        timeout=20,
    )

    assert token.status_code == 200  # the client-credentials login does not use the browser flow
    ks.verify_service_account_effective_roles(realm.api, backend["id"])  # raises unless exactly the allowlist


def test_the_master_realm_and_bootstrap_admin_are_unaffected(master) -> None:
    master_realm = bootstrap_admin_api(
        realm="master"
    )  # this login itself uses the bootstrap admin's password

    assert master_realm.get("")["browserFlow"] == "browser"
    assert ks.find_client(master_realm, "admin-cli")["directAccessGrantsEnabled"] is True


# ------------------------------------------------------------------ AccessHub's OIDC integration


def test_portal_sign_in_and_the_organization_claim_still_work(realm) -> None:
    alias = new_name()
    realm.api.request(
        "POST", "/organizations", json={"name": f"Test {alias}", "alias": alias, "enabled": True}
    )
    org = next(o for o in realm.api.get("/organizations", search=alias) if o["alias"] == alias)
    user = new_user(realm.api)
    realm.api.request("POST", f"/organizations/{org['id']}/members", json=user["id"])
    portal = ks.find_client(realm.api, ks.PORTAL_CLIENT)

    token = realm.api.get(
        f"/clients/{portal['id']}/evaluate-scopes/generate-example-access-token",
        scope="openid organization",
        userId=user["id"],
    )

    assert login_page(realm.name).status_code == 200  # the PKCE authorization request is accepted
    assert token["organization"] == {alias: {"id": org["id"]}}  # exactly one organization, with its id
    audience = token["aud"] if isinstance(token["aud"], list) else [token["aud"]]
    assert "accesshub-api" in audience
