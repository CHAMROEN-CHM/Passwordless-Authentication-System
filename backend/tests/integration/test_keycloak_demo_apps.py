"""Phase 4.1: the demo application clients `hr-app` / `finance-app`, against the REAL Keycloak - on TEMPORARY realms
only (`aht-realm-<12 hex>`, configured by the real setup script, deleted afterwards even on failure).

The development and master realms are fingerprinted before and after this module and must be identical; nothing
here ever targets them. Expected values are written out independently of the script's constants. Secrets are
generated in the test, never written to `.env`, and never printed (outputs are scanned for them).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from tests.integration.test_keycloak_passkey_only import full_fingerprint, ks, temporary_realm, unordered
from tests.support.keycloak_resources import KEYCLOAK, bootstrap_admin_api

pytestmark = pytest.mark.integration

EXPECTED = {
    "hr-app": {
        "name": "AccessHub demo: HR",
        "redirect": "http://localhost:8001/callback",
        "post_logout": "http://localhost:8001/",
        "backchannel": "http://host.docker.internal:8001/backchannel-logout",
    },
    "finance-app": {
        "name": "AccessHub demo: Finance",
        "redirect": "http://localhost:8002/callback",
        "post_logout": "http://localhost:8002/",
        "backchannel": "http://host.docker.internal:8002/backchannel-logout",
    },
}
MARKER = ("accesshub.managed-by", "keycloak_setup.py demo-apps")


class RedactedSecrets(dict):
    """The test's secrets. Always prints as <redacted>: assertion messages show the repr of what they inspect."""

    def __repr__(self) -> str:
        return "<redacted>"


class RedactedStr(str):
    __slots__ = ()

    def __repr__(self) -> str:
        return "<redacted>"


def new_app_secrets() -> dict[str, str]:
    return RedactedSecrets({client_id: secrets.token_urlsafe(32) for client_id in EXPECTED})


def hidden(target: SimpleNamespace) -> SimpleNamespace:
    """A temporary realm whose backend client secret prints as <redacted>."""
    target.secret = RedactedStr(target.secret)
    return target


def http() -> httpx.Client:
    return httpx.Client(follow_redirects=False, trust_env=False, timeout=20)


def oidc(realm: str, endpoint: str) -> str:
    return f"{KEYCLOAK}/realms/{realm}/protocol/openid-connect/{endpoint}"


def client_state(api: Any, client_id: str) -> dict[str, Any]:
    """A client's settings, scopes, roles and mappers (order-independent; no secret, no volatile 'access')."""
    client = ks.find_client(api, client_id)
    uid = client["id"]
    return unordered({
        "settings": {k: v for k, v in api.get(f"/clients/{uid}").items() if k not in {"secret", "access"}},
        "default": [s["name"] for s in api.get(f"/clients/{uid}/default-client-scopes")],
        "optional": [s["name"] for s in api.get(f"/clients/{uid}/optional-client-scopes")],
        "roles": [r["name"] for r in api.get(f"/clients/{uid}/roles")],
        "mappers": api.get(f"/clients/{uid}/protocol-mappers/models"),
    })  # fmt: skip


def secret_hash(api: Any, client_id: str) -> str:
    uid = ks.find_client(api, client_id)["id"]
    return hashlib.sha256(api.get(f"/clients/{uid}/client-secret")["value"].encode()).hexdigest()


def everything_but_the_demo_clients(api: Any) -> dict[str, Any]:
    return {
        "clients": {c["clientId"]: client_state(api, c["clientId"]) for c in api.get("/clients")
                    if c["clientId"] not in EXPECTED},
        "backend_secret": secret_hash(api, ks.BACKEND_CLIENT),
        "users": sorted(u["id"] for u in api.get("/users", max=1000, briefRepresentation="true")),
        "organizations": sorted(o["id"] for o in api.get("/organizations", max=1000)),
        "client_scopes": unordered(api.get("/client-scopes")),
    }  # fmt: skip


@pytest.fixture(scope="module", autouse=True)
def real_realms_untouched(master) -> Iterator[None]:
    dev, master_realm = bootstrap_admin_api(), bootstrap_admin_api(realm="master")
    before = (full_fingerprint(dev), full_fingerprint(master_realm))
    yield
    assert (full_fingerprint(dev), full_fingerprint(master_realm)) == before, "a real realm was changed!"


@pytest.fixture(scope="module")
def configured(master) -> Iterator[SimpleNamespace]:
    """One temporary realm: the full Phase 3 setup, then the demo clients applied once."""
    with temporary_realm(master, passkey_only=True) as target:
        hidden(target)
        others_before = everything_but_the_demo_clients(target.api)
        app_secrets = new_app_secrets()
        applied = ks.Plan(apply=True)
        ks.run(target.api, applied, target.secret, app_secrets=app_secrets)
        again = ks.Plan(apply=False)
        ks.run(target.api, again, target.secret, app_secrets=app_secrets)
        yield SimpleNamespace(**vars(target), app_secrets=app_secrets, applied=applied, again=again,
                              others_before=others_before)  # fmt: skip


@pytest.fixture
def fresh(master) -> Iterator[SimpleNamespace]:
    with temporary_realm(master, passkey_only=True) as target:
        yield hidden(target)


@pytest.fixture
def command_line(monkeypatch, capsys):
    """The REAL command line (main), with its admin sessions pointed at a temporary realm."""

    def run(target: SimpleNamespace, argv: list[str], **env: str) -> tuple[int, str, list[str]]:
        opened: list[str] = []
        real_admin_api = ks.AdminApi

        def temporary_realm_admin_api(*args: Any, **kwargs: Any) -> Any:
            api = real_admin_api(*args, **{**kwargs, "realm": target.name})
            opened.append(api.realm)
            return api

        monkeypatch.setattr(ks, "AdminApi", temporary_realm_admin_api)
        monkeypatch.setenv("ACCESSHUB_KEYCLOAK_CLIENT_SECRET", target.secret)
        for name in ("HR_APP_CLIENT_SECRET", "FINANCE_APP_CLIENT_SECRET"):
            monkeypatch.setenv(name, env.get(name, "__GENERATE__"))  # never the real .env's (if any)
        code = ks.main(argv)
        return code, capsys.readouterr().out, opened

    return run


# ------------------------------------------------------------------ T1 plan mode, T2 apply


def test_t1_plan_mode_lists_the_two_clients_and_changes_nothing(fresh) -> None:
    before = full_fingerprint(fresh.api)
    for app_secrets in (
        {"hr-app": None, "finance-app": None},
        new_app_secrets(),
    ):  # without, then with secrets
        plan = ks.Plan(apply=False)
        ks.run(fresh.api, plan, fresh.secret, app_secrets=app_secrets)
        for client_id, expected in EXPECTED.items():
            (create,) = [c for c in plan.changes if c.startswith(f"create client {client_id} (")]
            assert expected["redirect"] in create and expected["backchannel"] in create
        assert len(plan.changes) == 6  # per client: create, role, scopes - nothing else
        assert all(s not in line for s in app_secrets.values() if s for line in plan.changes + plan.notes)
    assert full_fingerprint(fresh.api) == before  # plan mode changed nothing
    assert ks.find_client(fresh.api, "hr-app") is None and ks.find_client(fresh.api, "finance-app") is None


def test_t2_apply_creates_both_clients_exactly_as_approved(configured) -> None:
    api = configured.api
    for client_id, expected in EXPECTED.items():
        state = client_state(api, client_id)
        s, attributes = state["settings"], state["settings"]["attributes"]
        assert s["name"] == expected["name"] and s["enabled"] is True and s["protocol"] == "openid-connect"
        assert s["publicClient"] is False and s["bearerOnly"] is False
        assert s["clientAuthenticatorType"] == "client-secret"
        assert s["standardFlowEnabled"] is True
        assert (s["implicitFlowEnabled"], s["directAccessGrantsEnabled"], s["serviceAccountsEnabled"]) == (
            False, False, False)  # fmt: skip
        assert s["consentRequired"] is False and s["frontchannelLogout"] is False
        assert s["fullScopeAllowed"] is False and s["webOrigins"] == []
        assert s["redirectUris"] == [expected["redirect"]]
        assert attributes["pkce.code.challenge.method"] == "S256"
        assert attributes["post.logout.redirect.uris"] == expected["post_logout"]
        assert attributes["backchannel.logout.url"] == expected["backchannel"]
        assert attributes["backchannel.logout.session.required"] == "true"
        assert attributes["oauth2.device.authorization.grant.enabled"] == "false"
        assert attributes[MARKER[0]] == MARKER[1]
        assert state["roles"] == ["user"]
        assert "organization" in state["default"] and "offline_access" not in state["default"]
        assert state["optional"] == []
        assert (
            state["mappers"] == []
        )  # no client-level mapper at all: no accesshub-api audience, no extra claim
        assert s["authenticationFlowBindingOverrides"] == {}  # the realm's passkey-only flow applies
        assert attributes["standard.token.exchange.enabled"] == "false"
        assert not s.get("adminUrl")
        uid = ks.find_client(api, client_id)["id"]
        stored = api.get(f"/clients/{uid}/client-secret")["value"]
        assert hmac.compare_digest(
            stored, configured.app_secrets[client_id]
        )  # its OWN secret (never printed)
    assert configured.again.changes == []  # applied and verified: nothing left to do


# ------------------------------------------------------------------ T3 confidential, T4 PKCE, T5/T6 exact URIs


def test_t3_confidential_clients_need_their_own_secret_and_only_the_code_flow(configured) -> None:
    token, device = oidc(configured.name, "token"), oidc(configured.name, "auth/device")
    other = {"hr-app": "finance-app", "finance-app": "hr-app"}
    with http() as client:
        for client_id, expected in EXPECTED.items():
            own = configured.app_secrets[client_id]
            code_grant = {"grant_type": "authorization_code", "code": "not-a-real-code",
                          "redirect_uri": expected["redirect"], "client_id": client_id}  # fmt: skip
            no_secret = client.post(token, data=code_grant)
            wrong_secret = client.post(
                token, data={**code_grant, "client_secret": configured.app_secrets[other[client_id]]}
            )
            right_secret = client.post(token, data={**code_grant, "client_secret": own})
            assert no_secret.status_code == 401 and wrong_secret.status_code == 401
            assert (
                right_secret.status_code == 400 and right_secret.json()["error"] == "invalid_grant"
            )  # auth passed
            for grant in ({"grant_type": "client_credentials"},
                          {"grant_type": "password", "username": "x", "password": "y"}):  # fmt: skip
                refused = client.post(token, data={**grant, "client_id": client_id, "client_secret": own})
                assert refused.status_code in (400, 401) and refused.json()["error"] == "unauthorized_client"
            device_flow = client.post(device, data={"client_id": client_id, "client_secret": own})
            assert (
                device_flow.status_code in (400, 401) and device_flow.json()["error"] == "unauthorized_client"
            )
            implicit = client.get(oidc(configured.name, "auth"), params={
                "client_id": client_id, "redirect_uri": expected["redirect"], "response_type": "token",
                "scope": "openid", "state": "s", "nonce": "n"})  # fmt: skip
            assert implicit.status_code == 302
            assert parse_qs(
                urlsplit(implicit.headers["location"]).fragment
                or urlsplit(implicit.headers["location"]).query
            )["error"] == ["unauthorized_client"]


def _authorize(
    client: httpx.Client, realm: str, client_id: str, redirect: str, **extra: str
) -> httpx.Response:
    params = {"client_id": client_id, "redirect_uri": redirect, "response_type": "code", "scope": "openid",
              "state": secrets.token_hex(8), "nonce": secrets.token_hex(8), **extra}  # fmt: skip
    return client.get(oidc(realm, "auth"), params={k: v for k, v in params.items() if v is not None})


S256 = {"code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256"}


def test_t4_pkce_s256_is_required(configured) -> None:
    with http() as client:
        for client_id, expected in EXPECTED.items():
            ok = _authorize(client, configured.name, client_id, expected["redirect"], **S256)
            assert (
                ok.status_code == 200 and "authenticateWebAuthnButton" in ok.text
            )  # control: the passkey page
            for broken in ({}, {"code_challenge_method": "S256"},
                           {"code_challenge": S256["code_challenge"], "code_challenge_method": "plain"},
                           {"code_challenge": S256["code_challenge"]}):  # fmt: skip
                refused = _authorize(client, configured.name, client_id, expected["redirect"], **broken)
                assert refused.status_code == 302, broken
                location = refused.headers["location"]
                assert location.startswith(expected["redirect"] + "?")
                query = parse_qs(urlsplit(location).query)
                assert query["error"] == ["invalid_request"] and "code" not in query, broken


@pytest.mark.parametrize(
    "variant",
    [
        "{origin}/other",
        "{origin}/callback/",
        "{origin}/callback?x=1",
        "{origin}/callback%23x",
        "http://127.0.0.1:{port}/callback",
        "http://localhost:8003/callback",
        "https://localhost:{port}/callback",
        "{other}",
        "http://evil.example/callback",
    ],
)
def test_t5_only_the_exact_redirect_uri_is_accepted(configured, variant: str) -> None:
    pairs = {"hr-app": ("http://localhost:8001", 8001, EXPECTED["finance-app"]["redirect"]),
             "finance-app": ("http://localhost:8002", 8002, EXPECTED["hr-app"]["redirect"])}  # fmt: skip
    with http() as client:
        for client_id, (origin, port, other) in pairs.items():
            redirect = variant.format(origin=origin, port=port, other=other)
            refused = _authorize(client, configured.name, client_id, redirect, **S256)
            assert refused.status_code == 400 and "location" not in refused.headers, (client_id, redirect)


def test_t6_only_the_exact_post_logout_uri_is_accepted(configured) -> None:
    with http() as client:
        for client_id, expected in EXPECTED.items():
            ok = client.get(oidc(configured.name, "logout"),
                            params={"client_id": client_id, "post_logout_redirect_uri": expected["post_logout"]})  # fmt: skip
            # Control. Measured (4.1): with no Keycloak session to end, Keycloak redirects straight to the registered
            # address - exactly that address (any query Keycloak adds aside), nothing else.
            assert ok.status_code == 302, ok.status_code
            target = urlsplit(ok.headers["location"])
            assert f"{target.scheme}://{target.netloc}{target.path}" == expected["post_logout"]
            other = EXPECTED["finance-app" if client_id == "hr-app" else "hr-app"]["post_logout"]
            origin = expected["post_logout"].rstrip("/")
            for bad in (other, expected["post_logout"] + "x", "http://evil.example/", expected["redirect"],
                        expected["post_logout"] + "?next=http://evil.example", expected["post_logout"] + "#x",
                        origin.upper() + "/", origin):  # fmt: skip
                refused = client.get(oidc(configured.name, "logout"),
                                     params={"client_id": client_id, "post_logout_redirect_uri": bad})  # fmt: skip
                assert refused.status_code == 400 and "location" not in refused.headers, (client_id, bad)


# ------------------------------------------------------------------ T7 scopes, T14 nothing else changed


def test_t7_organization_is_a_default_scope_and_the_portal_still_requests_it(configured) -> None:
    for client_id in EXPECTED:
        state = client_state(configured.api, client_id)
        assert "organization" in state["default"] and state["optional"] == []
    portal = client_state(configured.api, ks.PORTAL_CLIENT)
    assert (
        "organization" in portal["optional"] and "organization" not in portal["default"]
    )  # Phase 3, unchanged


def test_t14_the_portal_backend_and_everything_else_are_untouched(configured) -> None:
    after = everything_but_the_demo_clients(configured.api)
    assert after == configured.others_before
    assert set(after["clients"]) >= {ks.PORTAL_CLIENT, ks.BACKEND_CLIENT}


# ------------------------------------------------------------------ T13 idempotency and drift


def test_t13_a_second_run_changes_nothing_and_drift_is_corrected(fresh) -> None:
    app_secrets = new_app_secrets()
    ks.run(fresh.api, ks.Plan(apply=True), fresh.secret, app_secrets=app_secrets)
    settled = ks.Plan(apply=False)
    ks.run(fresh.api, settled, fresh.secret, app_secrets=app_secrets)
    assert settled.changes == []
    good = client_state(fresh.api, "hr-app")

    # Someone widens the redirect URIs, re-adds an optional offline scope and adds a role of their own.
    hr = ks.find_client(fresh.api, "hr-app")
    representation = fresh.api.get(f"/clients/{hr['id']}")
    fresh.api.request("PUT", f"/clients/{hr['id']}", json={
        **representation, "redirectUris": [*representation["redirectUris"], "http://localhost:8001/*"]})  # fmt: skip
    offline = next(s for s in fresh.api.get("/client-scopes") if s["name"] == "offline_access")
    fresh.api.request("PUT", f"/clients/{hr['id']}/optional-client-scopes/{offline['id']}")
    fresh.api.request("POST", f"/clients/{hr['id']}/roles", json={"name": "admin"})

    drift = ks.Plan(apply=False)
    ks.run(fresh.api, drift, fresh.secret, app_secrets=app_secrets)
    assert drift.changes == [
        "update hr-app settings: redirectUris",
        "remove optional scope 'offline_access' from hr-app",
    ]
    assert any("also has client roles ['admin'] (left untouched)" in note for note in drift.notes)

    ks.run(fresh.api, ks.Plan(apply=True), fresh.secret, app_secrets=app_secrets)
    fixed = client_state(fresh.api, "hr-app")
    assert fixed["settings"]["redirectUris"] == [EXPECTED["hr-app"]["redirect"]] and fixed["optional"] == []
    assert fixed["roles"] == ["admin", "user"]  # never deletes a role
    assert {k: v for k, v in fixed.items() if k != "roles"} == {k: v for k, v in good.items() if k != "roles"}


def _login_page_has_password_field(realm: str, client_id: str) -> bool:
    with http() as client:
        page = _authorize(client, realm, client_id, EXPECTED[client_id]["redirect"], **S256)
    assert page.status_code == 200
    return 'name="password"' in page.text


def test_t13b_drift_that_weakens_security_is_detected_and_reversed(fresh) -> None:
    """Review findings (4.1), reproduced on the real Keycloak: a per-client override to the built-in "browser" flow
    re-opens a PASSWORD form for that client; a client-level mapper can inject claims; an admin URL makes Keycloak
    call out. Each is reported in plan mode and reversed by --apply."""
    app_secrets = new_app_secrets()
    ks.run(fresh.api, ks.Plan(apply=True), fresh.secret, app_secrets=app_secrets)
    assert _login_page_has_password_field(fresh.name, "hr-app") is False

    hr = ks.find_client(fresh.api, "hr-app")
    representation = fresh.api.get(f"/clients/{hr['id']}")
    builtin = next(f for f in fresh.api.get("/authentication/flows") if f["alias"] == "browser")
    fresh.api.request("PUT", f"/clients/{hr['id']}", json={
        **representation, "authenticationFlowBindingOverrides": {"browser": builtin["id"]},
        "adminUrl": "http://evil.example/admin"})  # fmt: skip
    finance = ks.find_client(fresh.api, "finance-app")
    fresh.api.request("POST", f"/clients/{finance['id']}/protocol-mappers/models", json={
        "name": "injected-claim", "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": {"claim.name": "role", "claim.value": "admin", "jsonType.label": "String",
                   "access.token.claim": "true", "id.token.claim": "true"}})  # fmt: skip
    assert _login_page_has_password_field(fresh.name, "hr-app") is True  # the risk is real

    drift = ks.Plan(apply=False)
    ks.run(fresh.api, drift, fresh.secret, app_secrets=app_secrets)
    assert sorted(drift.changes) == sorted([
        "update hr-app settings: authenticationFlowBindingOverrides, adminUrl",
        "remove client mapper 'injected-claim' (oidc-hardcoded-claim-mapper) from finance-app",
    ])  # fmt: skip

    ks.run(fresh.api, ks.Plan(apply=True), fresh.secret, app_secrets=app_secrets)
    hr_after = fresh.api.get(f"/clients/{hr['id']}")
    assert hr_after["authenticationFlowBindingOverrides"] == {} and not hr_after.get("adminUrl")
    assert fresh.api.get(f"/clients/{finance['id']}/protocol-mappers/models") == []
    assert _login_page_has_password_field(fresh.name, "hr-app") is False  # passkey only again
    settled = ks.Plan(apply=False)
    ks.run(fresh.api, settled, fresh.secret, app_secrets=app_secrets)
    assert settled.changes == []


# ------------------------------------------------------------------ T15 secrets, through the real command line


def test_t15_secrets_are_required_to_apply_compared_never_overwritten_and_never_printed(
    fresh, command_line
) -> None:
    app_secrets = new_app_secrets()
    env = {
        "HR_APP_CLIENT_SECRET": app_secrets["hr-app"],
        "FINANCE_APP_CLIENT_SECRET": app_secrets["finance-app"],
    }

    code, out, opened = command_line(fresh, ["--demo-apps"])  # plan mode, without secrets
    assert code == 1 and "create client hr-app (" in out and "create client finance-app (" in out
    assert ks.find_client(fresh.api, "hr-app") is None

    code, out, _ = command_line(fresh, ["--demo-apps", "--apply"])  # apply without secrets
    assert code == 2 and "HR_APP_CLIENT_SECRET, FINANCE_APP_CLIENT_SECRET missing" in out
    assert ks.find_client(fresh.api, "hr-app") is None

    code, out, opened = command_line(fresh, ["--demo-apps", "--apply"], **env)
    assert code == 0, out
    assert "Verified" in out and opened == [fresh.name]
    hashes = {client_id: secret_hash(fresh.api, client_id) for client_id in EXPECTED}

    code, again, _ = command_line(fresh, ["--demo-apps", "--apply"], **env)
    assert code == 0 and "No changes" in again

    code, plan_without, _ = command_line(fresh, ["--demo-apps"])  # existing clients, no secrets: note only
    assert code == 0 and "secret check skipped for hr-app: HR_APP_CLIENT_SECRET is not set" in plan_without

    code, refused, _ = command_line(fresh, ["--demo-apps", "--apply"],
                                    **{**env, "HR_APP_CLIENT_SECRET": secrets.token_urlsafe(32)})  # fmt: skip
    assert code == 2 and "Refusing to overwrite a credential" in refused
    assert {client_id: secret_hash(fresh.api, client_id) for client_id in EXPECTED} == hashes  # never rotated

    weak = "weak-" + secrets.token_hex(4)  # present but far too short
    code, weak_out, _ = command_line(
        fresh, ["--demo-apps", "--apply"], **{**env, "FINANCE_APP_CLIENT_SECRET": weak}
    )
    assert (
        code == 2
        and "FINANCE_APP_CLIENT_SECRET shorter than 32 characters" in weak_out
        and weak not in weak_out
    )
    assert {client_id: secret_hash(fresh.api, client_id) for client_id in EXPECTED} == hashes

    printed = out + again + plan_without + refused + weak_out
    for value in [*app_secrets.values(), fresh.secret]:
        assert value not in printed


# ------------------------------------------------------------------ T16 ownership and guarded removal


def test_t16_an_unowned_client_is_never_adopted_changed_or_removed(fresh, command_line) -> None:
    fresh.api.request("POST", "/clients", json={"clientId": "hr-app", "publicClient": False,
                                                "secret": secrets.token_urlsafe(32)})  # fmt: skip
    before = client_state(fresh.api, "hr-app")

    for argv in (
        ["--demo-apps"],
        ["--remove-demo-apps"],
        ["--remove-demo-apps", "--apply", "--confirm-removal"],
    ):
        code, out, _ = command_line(fresh, argv, HR_APP_CLIENT_SECRET=secrets.token_urlsafe(32))
        assert code == 2 and "ownership marker" in out, argv

    assert client_state(fresh.api, "hr-app") == before  # untouched
    assert ks.find_client(fresh.api, "finance-app") is None  # and nothing created next to it


def test_t16_guarded_removal_deletes_exactly_the_two_owned_clients(fresh, command_line) -> None:
    app_secrets = new_app_secrets()
    ks.run(fresh.api, ks.Plan(apply=True), fresh.secret, app_secrets=app_secrets)
    others = everything_but_the_demo_clients(fresh.api)

    code, out, _ = command_line(fresh, ["--remove-demo-apps"])  # plan
    assert code == 1 and "delete client hr-app" in out and "delete client finance-app" in out
    code, out, _ = command_line(fresh, ["--remove-demo-apps", "--apply"])  # no confirmation
    assert code == 2 and "--confirm-removal" in out
    assert ks.find_client(fresh.api, "hr-app") is not None

    code, out, opened = command_line(fresh, ["--remove-demo-apps", "--apply", "--confirm-removal"])
    assert code == 0 and "Verified: the demo clients are gone" in out and opened == [fresh.name]
    assert ks.find_client(fresh.api, "hr-app") is None and ks.find_client(fresh.api, "finance-app") is None
    assert everything_but_the_demo_clients(fresh.api) == others  # nothing else removed or changed

    code, out, _ = command_line(fresh, ["--remove-demo-apps"])  # repeat: nothing left
    assert code == 0 and "not present" in out
