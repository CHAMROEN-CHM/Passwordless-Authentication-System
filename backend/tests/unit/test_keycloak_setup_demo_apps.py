"""Phase 4.1: the demo application clients in scripts/keycloak_setup.py - the rules that need no Keycloak.

The approved values are written out here independently (docs/phase-4-plan.md sections 15-20), so a change to the
script's constants fails these tests instead of silently redefining "correct". A small in-memory stand-in for
Keycloak's client endpoints records every call: plan mode, the ownership and secret refusals, and the temporary-realm
guard are shown to make NO change (the guard: no call at all). The real Keycloak behaviour is tested on temporary
realms in tests/integration/test_keycloak_demo_apps.py and tests/e2e/test_demo_app_clients.py.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from tests.support.keycloak_resources import setup_module

ks = setup_module()

APPROVED = {
    "hr-app": {
        "name": "AccessHub demo: HR",
        "redirect": "http://localhost:8001/callback",
        "post_logout": "http://localhost:8001/",
        "backchannel": "http://host.docker.internal:8001/backchannel-logout",
        "secret_env": "HR_APP_CLIENT_SECRET",
    },
    "finance-app": {
        "name": "AccessHub demo: Finance",
        "redirect": "http://localhost:8002/callback",
        "post_logout": "http://localhost:8002/",
        "backchannel": "http://host.docker.internal:8002/backchannel-logout",
        "secret_env": "FINANCE_APP_CLIENT_SECRET",
    },
}
TEST_SECRET = "unit-test-secret-" + "0" * 24


class FakeKeycloak:
    """Just the client endpoints the demo-client steps use. `writable=False` turns every write into a failure."""

    def __init__(self, realm: str = "aht-realm-0123456789ab", *, writable: bool = True) -> None:
        self.realm, self.writable = realm, writable
        self.calls: list[tuple[str, str]] = []
        self.clients: dict[str, dict[str, Any]] = {}
        self.secrets: dict[str, str] = {}
        self.roles: dict[str, set[str]] = {}
        self.default_scopes: dict[str, set[str]] = {}
        self.optional_scopes: dict[str, set[str]] = {}
        self.mappers: dict[str, list[dict[str, Any]]] = {}

    def add_client(self, body: dict[str, Any], *, secret: str = TEST_SECRET) -> str:
        uid = str(uuid.uuid4())
        self.clients[uid] = {"id": uid, **{k: v for k, v in body.items() if k != "secret"}}
        self.secrets[uid] = secret
        self.roles[uid] = set()
        self.default_scopes[uid] = {"profile", "email", "roles", "web-origins", "acr", "basic"}
        self.optional_scopes[uid] = {"address", "phone", "offline_access", "organization", "microprofile-jwt"}
        self.mappers[uid] = []
        self.clients[uid].setdefault("authenticationFlowBindingOverrides", {})
        return uid

    def get(self, path: str, **params: Any) -> Any:
        return self.request("GET", path, params=params or None)

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        self.calls.append((method, path))
        if method != "GET":
            assert self.writable, f"unexpected write: {method} {path}"
            return self._write(method, path, kwargs.get("json"))
        params = kwargs.get("params") or {}
        if path == "/clients":
            return [c for c in self.clients.values() if c["clientId"] == params.get("clientId")]
        parts = path.strip("/").split("/")
        uid = parts[1]
        if len(parts) == 2:
            return self.clients[uid]
        tail = "/".join(parts[2:])
        if tail == "client-secret":
            return {"value": self.secrets[uid]}
        if tail == "roles":
            return [{"name": r} for r in sorted(self.roles[uid])]
        if tail == "default-client-scopes":
            return [{"name": s, "id": s} for s in sorted(self.default_scopes[uid])]
        if tail == "optional-client-scopes":
            return [{"name": s, "id": s} for s in sorted(self.optional_scopes[uid])]
        if tail == "protocol-mappers/models":
            return list(self.mappers[uid])
        raise AssertionError(f"unexpected GET {path}")

    def _write(self, method: str, path: str, body: Any) -> None:
        parts = path.strip("/").split("/")
        if method == "POST" and path == "/clients":
            self.add_client(body, secret=body["secret"])
        elif method == "PUT" and len(parts) == 2:
            # As Keycloak: an override is removed ONLY when its key is sent with an empty value; keys not sent are
            # kept (so an empty map changes nothing).
            overrides = dict(self.clients[parts[1]].get("authenticationFlowBindingOverrides") or {})
            for key, value in (body.get("authenticationFlowBindingOverrides") or {}).items():
                if value:
                    overrides[key] = value
                else:
                    overrides.pop(key, None)
            self.clients[parts[1]] = {**body, "id": parts[1], "authenticationFlowBindingOverrides": overrides}
        elif method == "DELETE" and len(parts) == 5 and parts[2] == "protocol-mappers":
            self.mappers[parts[1]] = [m for m in self.mappers[parts[1]] if m["id"] != parts[4]]
        elif method == "DELETE" and len(parts) == 2:
            del self.clients[parts[1]]
        elif method == "POST" and parts[2] == "roles":
            self.roles[parts[1]].add(body["name"])
        elif parts[2] in ("default-client-scopes", "optional-client-scopes"):
            target = self.default_scopes if parts[2].startswith("default") else self.optional_scopes
            other = self.optional_scopes if target is self.default_scopes else self.default_scopes
            if method == "PUT" and parts[3] in other[parts[1]]:
                return  # as Keycloak 26.8.1 (measured): a scope linked one way is NOT added the other way
            (target[parts[1]].add if method == "PUT" else target[parts[1]].discard)(parts[3])
        else:
            raise AssertionError(f"unexpected write {method} {path}")

    def writes(self) -> list[tuple[str, str]]:
        return [call for call in self.calls if call[0] != "GET"]


class NoCalls:
    """Any use at all fails: proves a refusal happens before Keycloak is touched."""

    def __init__(self, realm: str) -> None:
        self.realm = realm

    def get(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Keycloak was called")

    def request(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Keycloak was called")


ORG_SCOPE = {"id": "organization", "name": "organization"}
BOTH = {"hr-app": TEST_SECRET, "finance-app": TEST_SECRET + "-f"}


def owned_body(app: Any) -> dict[str, Any]:
    return {k: v for k, v in ks.app_client_body(app, TEST_SECRET).items() if k != "secret"}


# ------------------------------------------------------------------ T18: the configuration's own rules


def test_the_shipped_configuration_is_exactly_the_approved_one() -> None:
    assert ks.all_app_config_problems() == []
    assert {app.client_id for app in ks.APP_CLIENTS} == set(APPROVED)
    for app in ks.APP_CLIENTS:
        expected = APPROVED[app.client_id]
        assert (app.name, app.redirect_uri, app.post_logout_uri, app.backchannel_url, app.secret_env) == (
            expected["name"], expected["redirect"], expected["post_logout"], expected["backchannel"],
            expected["secret_env"],
        )  # fmt: skip


@pytest.mark.parametrize(
    "change",
    [
        {"client_id": "payroll-app"},
        {"host": "127.0.0.1"},
        {"host": "evil.example"},
        {"port": 8003},
        {"callback_path": "/callback*"},
        {"callback_path": "/*"},
        {"callback_path": "/callback?x=1"},
        {"callback_path": "/callback#x"},
        {"callback_path": "/other"},
        {"post_logout_path": "/signed-out"},
        {"backchannel_path": "/logout"},
        {"backchannel_host": "localhost"},
        {"backchannel_host": "evil.example"},
        {"secret_env": "PORTAL_HR_CLIENT_SECRET"},
        {"secret_env": "VITE_HR_CLIENT_SECRET"},
        {"secret_env": "ACCESSHUB_HR_CLIENT_SECRET"},
        {"secret_env": "hr_app_client_secret"},
        {"secret_env": "HR_APP_PASSWORD"},
    ],
    ids=lambda change: next(iter(change.items()))[0] + "=" + str(next(iter(change.values()))),
)
def test_a_configuration_breaking_a_rule_is_refused(change: dict[str, Any]) -> None:
    hr, finance = ks.APP_CLIENTS
    broken = type(hr)(**{**hr.__dict__, **change})
    assert ks.app_config_problems(broken) != []
    assert ks.all_app_config_problems((broken, finance)) != []


@pytest.mark.parametrize("shared", ["client_id", "port", "secret_env"])
def test_two_clients_may_not_share_an_id_a_port_or_a_secret(shared: str) -> None:
    hr, finance = ks.APP_CLIENTS
    twin = type(finance)(**{**finance.__dict__, shared: getattr(hr, shared)})
    assert any(shared in problem for problem in ks.all_app_config_problems((hr, twin)))


def test_the_client_representation_is_confidential_code_flow_only() -> None:
    for app in ks.APP_CLIENTS:
        settings, attributes = ks.app_settings(app), ks.app_attributes(app)
        assert settings["publicClient"] is False and settings["bearerOnly"] is False
        assert settings["clientAuthenticatorType"] == "client-secret"
        assert settings["standardFlowEnabled"] is True
        assert (settings["implicitFlowEnabled"], settings["directAccessGrantsEnabled"],
                settings["serviceAccountsEnabled"]) == (False, False, False)  # fmt: skip
        assert settings["fullScopeAllowed"] is False and settings["webOrigins"] == []
        assert settings["frontchannelLogout"] is False and settings["consentRequired"] is False
        assert settings["redirectUris"] == [APPROVED[app.client_id]["redirect"]]
        assert attributes["pkce.code.challenge.method"] == "S256"
        assert attributes["post.logout.redirect.uris"] == APPROVED[app.client_id]["post_logout"]
        assert attributes["backchannel.logout.url"] == APPROVED[app.client_id]["backchannel"]
        assert attributes["backchannel.logout.session.required"] == "true"
        assert attributes["oauth2.device.authorization.grant.enabled"] == "false"
        assert attributes[ks.OWNERSHIP_ATTRIBUTE] == ks.OWNERSHIP_VALUE
        assert "secret" not in settings and "secret" not in attributes


def test_the_secret_appears_only_in_the_create_body_never_in_a_description() -> None:
    for app in ks.APP_CLIENTS:
        assert ks.app_client_body(app, TEST_SECRET)["secret"] == TEST_SECRET
        description = ks.describe_app(app)
        assert TEST_SECRET not in description
        assert APPROVED[app.client_id]["redirect"] in description and "PKCE S256" in description


# ------------------------------------------------------------------ the temporary-realm guard (Phase 4.1)


@pytest.mark.parametrize(
    "realm", ["accesshub", "master", "aht-realm-0123", "aht-realm-0123456789AB", "x-aht-realm-0123456789ab"]
)
def test_applying_the_demo_clients_is_refused_outside_a_temporary_realm_before_any_call(realm: str) -> None:
    with pytest.raises(ks.SetupRefused, match="not approved"):
        ks.run(NoCalls(realm), ks.Plan(apply=True), "backend-secret", app_secrets=BOTH)
    with pytest.raises(ks.SetupRefused, match="not approved"):
        ks.remove_app_clients(NoCalls(realm), ks.Plan(apply=True))


def test_without_the_demo_flag_run_never_reaches_the_demo_steps(monkeypatch) -> None:
    reached: list[str] = []
    monkeypatch.setattr(ks, "run_app_clients", lambda *a, **k: reached.append("demo"))
    monkeypatch.setattr(ks, "ensure_backend_client", lambda *a, **k: None)
    monkeypatch.setattr(ks, "ensure_organization_mapper", lambda *a, **k: None)
    monkeypatch.setattr(ks, "ensure_portal_client", lambda *a, **k: None)
    monkeypatch.setattr(ks, "ensure_user_profile_permissions", lambda *a, **k: None)
    monkeypatch.setattr(ks, "run_passkey_only", lambda *a, **k: None)
    api = FakeKeycloak(realm="accesshub", writable=False)
    api.get = lambda path, **params: [ORG_SCOPE] if path == "/client-scopes" else []  # type: ignore[method-assign]

    ks.run(api, ks.Plan(apply=True), "backend-secret")  # the default: as before Phase 4.1

    assert reached == []


# ------------------------------------------------------------------ plan mode, ownership, secrets (stand-in)


def test_plan_mode_lists_both_clients_and_writes_nothing_even_without_secrets() -> None:
    api = FakeKeycloak(writable=False)
    plan = ks.Plan(apply=False)

    ks.run_app_clients(api, plan, {"hr-app": None, "finance-app": None}, ORG_SCOPE)

    assert api.writes() == []
    for client_id in APPROVED:
        assert any(change.startswith(f"create client {client_id} (") for change in plan.changes)
        assert f"create client role 'user' on {client_id}" in plan.changes
    assert all(TEST_SECRET not in line for line in plan.changes + plan.notes)


def test_apply_creates_both_then_a_second_run_changes_nothing() -> None:
    api = FakeKeycloak()
    ks.run_app_clients(api, ks.Plan(apply=True), BOTH, ORG_SCOPE)
    for uid, client in api.clients.items():
        assert api.roles[uid] == {"user"}
        assert "organization" in api.default_scopes[uid] and api.optional_scopes[uid] == set()
        assert client["attributes"][ks.OWNERSHIP_ATTRIBUTE] == ks.OWNERSHIP_VALUE
        assert api.secrets[uid] == BOTH[client["clientId"]]  # each created with ITS OWN secret
    writes = len(api.writes())

    again = ks.Plan(apply=False)
    ks.run_app_clients(api, again, BOTH, ORG_SCOPE)

    assert again.changes == [] and len(api.writes()) == writes


def test_apply_without_a_secret_never_creates_a_client() -> None:
    api = FakeKeycloak()
    with pytest.raises(ks.SetupRefused, match="HR_APP_CLIENT_SECRET is missing"):
        ks.run_app_clients(api, ks.Plan(apply=True), {"hr-app": None, "finance-app": TEST_SECRET}, ORG_SCOPE)
    assert api.writes() == []


def test_a_client_without_the_ownership_marker_is_never_adopted_or_removed() -> None:
    api = FakeKeycloak(writable=False)
    hr = ks.APP_CLIENTS[0]
    api.add_client({"clientId": hr.client_id, **ks.app_settings(hr), "attributes": {}})  # someone else's

    with pytest.raises(ks.SetupRefused, match="ownership marker"):
        ks.run_app_clients(api, ks.Plan(apply=False), BOTH, ORG_SCOPE)
    with pytest.raises(ks.SetupRefused, match="ownership marker"):
        ks.remove_app_clients(api, ks.Plan(apply=False))
    assert api.writes() == []


def test_a_different_stored_secret_is_refused_never_overwritten() -> None:
    api = FakeKeycloak(writable=False)
    for app in ks.APP_CLIENTS:
        uid = api.add_client(owned_body(app), secret="the-stored-secret-" + "1" * 20)
        api.roles[uid] = {"user"}

    with pytest.raises(ks.SetupRefused, match="differs") as refused:
        ks.run_app_clients(api, ks.Plan(apply=False), BOTH, ORG_SCOPE)

    assert TEST_SECRET not in str(refused.value) and "the-stored-secret" not in str(refused.value)
    assert api.writes() == []


def test_plan_without_secrets_notes_the_skipped_check_on_existing_clients() -> None:
    api = FakeKeycloak(writable=False)
    for app in ks.APP_CLIENTS:
        uid = api.add_client(owned_body(app))
        api.roles[uid] = {"user"}
        api.default_scopes[uid].add("organization")
        api.optional_scopes[uid] = set()
    plan = ks.Plan(apply=False)

    ks.run_app_clients(api, plan, {"hr-app": None, "finance-app": None}, ORG_SCOPE)

    assert plan.changes == []
    assert [n for n in plan.notes if "secret check skipped" in n] == [
        "secret check skipped for hr-app: HR_APP_CLIENT_SECRET is not set (apply will refuse)",
        "secret check skipped for finance-app: FINANCE_APP_CLIENT_SECRET is not set (apply will refuse)",
    ]


def test_removal_deletes_exactly_the_two_owned_clients() -> None:
    api = FakeKeycloak()
    for app in ks.APP_CLIENTS:
        api.add_client(owned_body(app))
    portal = api.add_client({"clientId": "accesshub-portal", "attributes": {}})

    listed = ks.Plan(apply=False)
    ks.remove_app_clients(api, listed)
    assert api.writes() == [] and len(listed.changes) == 2

    ks.remove_app_clients(api, ks.Plan(apply=True))

    assert [c["clientId"] for c in api.clients.values()] == ["accesshub-portal"]
    assert [m for m, _p in api.writes()] == ["DELETE", "DELETE"] and portal in api.clients


# ------------------------------------------------------------------ the command line (no Keycloak reached)


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--demo-apps", "--remove-demo-apps"], "cannot be combined"),
        (["--confirm-removal"], "only belongs to --remove-demo-apps"),
        (["--remove-demo-apps", "--apply"], "needs --confirm-removal"),
    ],
)
def test_the_command_line_refuses_unsafe_combinations(monkeypatch, capsys, argv, message) -> None:
    monkeypatch.setattr(ks, "AdminApi", lambda *a, **k: pytest.fail("Keycloak must not be contacted"))
    assert ks.main(argv) == 2
    assert message in capsys.readouterr().out


def test_apply_without_the_two_secrets_is_refused_and_names_only_the_variables(monkeypatch, capsys) -> None:
    settings = {"ACCESSHUB_KEYCLOAK_CLIENT_SECRET": "backend-" + "2" * 30, "HR_APP_CLIENT_SECRET": TEST_SECRET,
                "FINANCE_APP_CLIENT_SECRET": "__GENERATE__", "KC_BOOTSTRAP_ADMIN_USERNAME": "u",
                "KC_BOOTSTRAP_ADMIN_PASSWORD": "p"}  # fmt: skip
    monkeypatch.setattr(ks, "load_settings", lambda: dict(settings))
    monkeypatch.setattr(ks, "AdminApi", lambda *a, **k: pytest.fail("Keycloak must not be contacted"))

    assert ks.main(["--demo-apps", "--apply"]) == 2

    output = capsys.readouterr().out
    assert "REFUSED: FINANCE_APP_CLIENT_SECRET missing" in output
    assert TEST_SECRET not in output and "backend-" not in output


def test_the_command_line_apply_reaches_the_guard_for_the_real_realm(monkeypatch, capsys) -> None:
    """--demo-apps --apply against the default realm ("accesshub"): refused before ANY admin call."""
    settings = {"ACCESSHUB_KEYCLOAK_CLIENT_SECRET": "backend-" + "2" * 30, "HR_APP_CLIENT_SECRET": TEST_SECRET,
                "FINANCE_APP_CLIENT_SECRET": TEST_SECRET + "f", "KC_BOOTSTRAP_ADMIN_USERNAME": "u",
                "KC_BOOTSTRAP_ADMIN_PASSWORD": "p"}  # fmt: skip
    monkeypatch.setattr(ks, "load_settings", lambda: dict(settings))
    opened: list[str] = []

    def no_calls_admin(*args: Any, realm: str = ks.REALM, **kwargs: Any) -> NoCalls:
        opened.append(realm)
        return NoCalls(realm)

    monkeypatch.setattr(ks, "AdminApi", no_calls_admin)

    assert ks.main(["--demo-apps", "--apply"]) == 2
    assert ks.main(["--remove-demo-apps", "--apply", "--confirm-removal"]) == 2

    output = capsys.readouterr().out
    assert output.count("is not approved") == 2 and opened == ["accesshub", "accesshub"]
    assert TEST_SECRET not in output


# ------------------------------------------------------------------ review findings (4.1): drift that weakens security


def configured(api: FakeKeycloak) -> dict[str, str]:
    """Both demo clients created and settled; returns {client id: uuid}."""
    ks.run_app_clients(api, ks.Plan(apply=True), BOTH, ORG_SCOPE)
    return {c["clientId"]: uid for uid, c in api.clients.items()}


def test_the_representation_pins_the_passkey_flow_and_no_token_exchange() -> None:
    for app in ks.APP_CLIENTS:
        assert ks.app_settings(app)["authenticationFlowBindingOverrides"] == {}
        assert ks.app_attributes(app)["standard.token.exchange.enabled"] == "false"


def test_a_password_flow_override_is_detected_and_really_cleared() -> None:
    """Measured: an override to Keycloak's built-in "browser" flow re-opens a PASSWORD form for that client."""
    api = FakeKeycloak()
    hr = configured(api)["hr-app"]
    api.clients[hr]["authenticationFlowBindingOverrides"] = {"browser": "built-in-browser-flow-id"}

    plan = ks.Plan(apply=False)
    ks.run_app_clients(api, plan, BOTH, ORG_SCOPE)
    assert plan.changes == ["update hr-app settings: authenticationFlowBindingOverrides"]

    ks.run_app_clients(api, ks.Plan(apply=True), BOTH, ORG_SCOPE)
    assert api.clients[hr]["authenticationFlowBindingOverrides"] == {}  # really gone (not just "sent {}")
    again = ks.Plan(apply=False)
    ks.run_app_clients(api, again, BOTH, ORG_SCOPE)
    assert again.changes == []


def test_any_client_level_mapper_is_drift_and_is_removed() -> None:
    api = FakeKeycloak()
    finance = configured(api)["finance-app"]
    api.mappers[finance] = [{"id": "m1", "name": "sneaky", "protocolMapper": "oidc-hardcoded-claim-mapper"}]

    plan = ks.Plan(apply=False)
    ks.run_app_clients(api, plan, BOTH, ORG_SCOPE)
    assert plan.changes == ["remove client mapper 'sneaky' (oidc-hardcoded-claim-mapper) from finance-app"]
    with pytest.raises(ks.SetupRefused, match="client mapper 'sneaky'"):
        ks.verify_app_client(api, finance, ks.APP_CLIENTS[1])

    ks.run_app_clients(api, ks.Plan(apply=True), BOTH, ORG_SCOPE)
    assert api.mappers[finance] == []


def test_an_admin_url_is_drift_and_is_cleared() -> None:
    api = FakeKeycloak()
    hr = configured(api)["hr-app"]
    api.clients[hr]["adminUrl"] = "http://evil.example/admin"

    plan = ks.Plan(apply=False)
    ks.run_app_clients(api, plan, BOTH, ORG_SCOPE)
    assert plan.changes == ["update hr-app settings: adminUrl"]
    ks.run_app_clients(api, ks.Plan(apply=True), BOTH, ORG_SCOPE)
    assert not api.clients[hr].get("adminUrl")


@pytest.mark.parametrize("short", ["weak-secret-value", "w" * 31])
def test_a_weak_secret_is_refused_before_anything_is_written(short: str, monkeypatch, capsys) -> None:
    api = FakeKeycloak()
    with pytest.raises(ks.SetupRefused, match="FINANCE_APP_CLIENT_SECRET shorter than 32"):
        ks.run_app_clients(api, ks.Plan(apply=True), {"hr-app": TEST_SECRET, "finance-app": short}, ORG_SCOPE)
    assert api.writes() == []

    settings = {"ACCESSHUB_KEYCLOAK_CLIENT_SECRET": "backend-" + "2" * 30, "HR_APP_CLIENT_SECRET": short,
                "FINANCE_APP_CLIENT_SECRET": TEST_SECRET, "KC_BOOTSTRAP_ADMIN_USERNAME": "u",
                "KC_BOOTSTRAP_ADMIN_PASSWORD": "p"}  # fmt: skip
    monkeypatch.setattr(ks, "load_settings", lambda: dict(settings))
    monkeypatch.setattr(ks, "AdminApi", lambda *a, **k: pytest.fail("Keycloak must not be contacted"))
    assert ks.main(["--demo-apps", "--apply"]) == 2
    output = capsys.readouterr().out
    assert "HR_APP_CLIENT_SECRET shorter than 32" in output and short not in output
