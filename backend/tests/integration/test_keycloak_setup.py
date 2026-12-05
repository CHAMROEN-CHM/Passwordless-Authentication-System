"""Keycloak setup script (C7) and the service account's real permissions.

Tests against the live dev realm only READ it. Everything that applies, refuses or attempts a change (--apply,
a wrong client secret, over-granting the service account, the service account's forbidden write attempts) runs on
a TEMPORARY realm - since Phase 4.1 also the three that used to target the dev realm - and proves the dev and
master realms unchanged.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import secrets
import subprocess
import sys
from typing import Any

import httpx
import pytest

from app.auth.jwks import JwksCache, fetch_jwks
from app.auth.tokens import InvalidTokenError, TokenValidator
from app.core.config import Settings
from app.core.http import build_keycloak_http_client
from tests.conftest import PROJECT_ROOT
from tests.integration.test_keycloak_passkey_only import (
    APPROVED_DISABLED_ACTIONS,
    APPROVED_FLOW_SHAPE,
    APPROVED_POLICY,
    full_fingerprint,
    input_names,
    login_page,
    temporary_realm,
    unordered,
)
from tests.support.keycloak_resources import bootstrap_admin_api

pytestmark = pytest.mark.integration

SCRIPT = PROJECT_ROOT / "scripts" / "keycloak_setup.py"
_spec = importlib.util.spec_from_file_location("keycloak_setup", SCRIPT)
ks = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = ks  # dataclasses need the module registered
_spec.loader.exec_module(ks)


def run_setup(*args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


@pytest.fixture(scope="module")
def admin() -> Any:
    settings = ks.load_settings()
    return ks.AdminApi(
        "http://localhost:8080",
        settings["KC_BOOTSTRAP_ADMIN_USERNAME"],
        settings["KC_BOOTSTRAP_ADMIN_PASSWORD"],
    )


def _ids(admin) -> dict[str, str]:
    backend = ks.find_client(admin, ks.BACKEND_CLIENT)
    account = admin.get(f"/clients/{backend['id']}/service-account-user")
    return {
        "backend": backend["id"],
        "portal": ks.find_client(admin, ks.PORTAL_CLIENT)["id"],
        "management": ks.find_client(admin, ks.REALM_MANAGEMENT)["id"],
        "account": account["id"],
    }


@pytest.fixture(scope="module")
def ids(admin) -> dict[str, str]:
    return _ids(admin)


def _snapshot(admin, ids) -> dict[str, Any]:
    secret = admin.get(f"/clients/{ids['backend']}/client-secret")["value"]
    return {
        "users": sorted(u["id"] for u in admin.get("/users", max=1000, briefRepresentation="true")),
        "organizations": sorted(o["id"] for o in admin.get("/organizations", max=1000)),
        "clients": sorted(c["clientId"] for c in admin.get("/clients")),
        "admin_roles": sorted(r["name"] for r in admin.get(f"/clients/{ids['management']}/roles")),
        "backend_secret_sha256": hashlib.sha256(secret.encode()).hexdigest(),
    }


def _effective_admin_roles(admin, ids) -> set[str]:
    path = f"/users/{ids['account']}/role-mappings/clients/{ids['management']}/composite"
    return {r["name"] for r in admin.get(path)}


# ------------------------------------------------------------------ the script


def test_realm_matches_the_desired_configuration() -> None:
    result = run_setup()
    assert result.returncode == 0, result.stdout
    assert "No changes" in result.stdout


def _command_line_on(target: Any, monkeypatch) -> list[str]:
    """Points the REAL command line's admin sessions at a temporary realm (with that realm's own random backend
    secret); returns the list of realms it opened."""
    opened: list[str] = []
    real_admin_api = ks.AdminApi

    def temporary_realm_admin_api(*args: Any, **kwargs: Any) -> Any:
        api = real_admin_api(*args, **{**kwargs, "realm": target.name})
        opened.append(api.realm)
        return api

    monkeypatch.setattr(ks, "AdminApi", temporary_realm_admin_api)
    monkeypatch.setenv("ACCESSHUB_KEYCLOAK_CLIENT_SECRET", target.secret)
    return opened


def test_apply_is_idempotent_and_changes_nothing_else(master, monkeypatch, capsys) -> None:
    """Rewritten in Phase 4.1 to a TEMPORARY realm - it used to run --apply against the development realm. The
    real command line's --apply on an already configured realm finds nothing to do and changes nothing: users,
    organizations, clients, roles, the credential and every setting. (That the development realm itself matches
    the desired configuration is checked read-only by test_realm_matches_the_desired_configuration.)"""
    before_real, now_real = _realms_that_must_not_change()
    with temporary_realm(master, passkey_only=True) as target:
        temp = _ids(target.api)
        snapshot, fingerprint = _snapshot(target.api, temp), full_fingerprint(target.api)
        opened = _command_line_on(target, monkeypatch)

        code = ks.main(["--apply"])

        output = capsys.readouterr().out
        assert code == 0, output
        assert "No changes" in output and "Verified" in output
        assert _snapshot(target.api, temp) == snapshot  # users, orgs, clients, roles AND the credential
        assert full_fingerprint(target.api) == fingerprint  # and every setting
        assert opened == [target.name] and target.secret not in output
    assert now_real() == before_real, "the development or master realm was changed!"


def _realms_that_must_not_change() -> tuple[Any, ...]:
    """The dev realm (everything, plus its service account's exact role mappings) and the master realm."""
    dev, master_realm = bootstrap_admin_api(), bootstrap_admin_api(realm="master")
    account = _ids(dev)["account"]

    def state() -> tuple[str, Any, str]:
        mappings = unordered(dev.get(f"/users/{account}/role-mappings"))
        return full_fingerprint(dev), mappings, full_fingerprint(master_realm)

    return state(), state


def test_extra_admin_role_is_removed_from_the_service_account_but_never_deleted(
    master, monkeypatch, capsys
) -> None:
    """Someone over-grants the service account; the REAL command line (main) reports it in plan mode and
    --apply removes the ASSIGNMENT while the role itself survives. Runs on a TEMPORARY realm: the command
    line's admin sessions are pointed at it, with that realm's own random client secret."""
    before, now = _realms_that_must_not_change()
    with temporary_realm(master, passkey_only=True) as target:
        temp = _ids(target.api)
        opened: list[str] = []
        real_admin_api = ks.AdminApi

        def temporary_realm_admin_api(*args: Any, **kwargs: Any) -> Any:
            api = real_admin_api(*args, **{**kwargs, "realm": target.name})
            opened.append(api._realm)
            return api

        monkeypatch.setattr(ks, "AdminApi", temporary_realm_admin_api)
        monkeypatch.setenv("ACCESSHUB_KEYCLOAK_CLIENT_SECRET", target.secret)

        base = f"/users/{temp['account']}/role-mappings/clients/{temp['management']}"
        view_realm = target.api.get(f"/clients/{temp['management']}/roles/view-realm")
        target.api.request("POST", base, json=[view_realm])  # simulate someone over-granting
        assert "view-realm" in _effective_admin_roles(target.api, temp)  # the over-grant is real

        plan_exit = ks.main([])
        plan_output = capsys.readouterr().out
        assert plan_exit == 1 and "view-realm" in plan_output
        assert "view-realm" in _effective_admin_roles(target.api, temp)  # plan mode changed nothing

        applied_exit = ks.main(["--apply"])
        applied_output = capsys.readouterr().out
        assert applied_exit == 0, applied_output
        assert _effective_admin_roles(target.api, temp) == {"manage-users", "manage-organizations"}
        assert (
            target.api.get(f"/clients/{temp['management']}/roles/view-realm")["name"] == "view-realm"
        )  # role still exists

        assert opened == [target.name, target.name]  # both runs used ONLY the temporary realm
        assert target.secret not in plan_output + applied_output  # no credential printed

    assert now() == before, "the development or master realm was changed!"


def test_refuses_anything_but_a_local_keycloak() -> None:
    result = run_setup("--apply", ACCESSHUB_KEYCLOAK_PUBLIC_URL="https://keycloak.example.com")
    assert result.returncode == 2 and "REFUSED" in result.stdout


def test_refuses_to_overwrite_a_different_client_secret(master, monkeypatch, capsys) -> None:
    """Rewritten in Phase 4.1 to a TEMPORARY realm (it used to run --apply against the development realm)."""
    before_real, now_real = _realms_that_must_not_change()
    wrong = "definitely-not-the-stored-secret-" + secrets.token_hex(8)
    with temporary_realm(master, passkey_only=True) as target:
        temp = _ids(target.api)
        stored = _snapshot(target.api, temp)["backend_secret_sha256"]
        fingerprint = full_fingerprint(target.api)
        opened = _command_line_on(target, monkeypatch)
        monkeypatch.setenv("ACCESSHUB_KEYCLOAK_CLIENT_SECRET", wrong)

        code = ks.main(["--apply"])

        output = capsys.readouterr().out
        assert code == 2 and "Refusing to overwrite a credential" in output
        assert _snapshot(target.api, temp)["backend_secret_sha256"] == stored  # never overwritten
        assert full_fingerprint(target.api) == fingerprint  # and nothing else changed
        assert opened == [target.name] and wrong not in output and target.secret not in output
    assert now_real() == before_real, "the development or master realm was changed!"


def test_portal_client_is_a_safe_public_client(admin, ids) -> None:
    portal = admin.get(f"/clients/{ids['portal']}")
    optional = {s["name"] for s in admin.get(f"/clients/{ids['portal']}/optional-client-scopes")}
    default = {s["name"] for s in admin.get(f"/clients/{ids['portal']}/default-client-scopes")}

    assert portal["publicClient"] is True
    assert portal["directAccessGrantsEnabled"] is False and portal["implicitFlowEnabled"] is False
    assert portal["redirectUris"] == ["http://localhost:5173/auth/callback"]  # exact, no wildcard
    assert portal["attributes"]["pkce.code.challenge.method"] == "S256"
    assert portal["fullScopeAllowed"] is False
    assert "organization" in optional and "organization" not in default  # must be requested explicitly


# ------------------------------------------------------------------ passkey-only login (3.4), on the dev realm itself


def test_the_dev_realm_is_passkey_only(admin) -> None:
    """Applied 2026-11-23. Checked against the INDEPENDENT approved values, not the script's own."""
    realm = admin.get("")
    for key, value in APPROVED_POLICY.items():
        actual = sorted(realm[key]) if isinstance(realm[key], list) else realm[key]
        assert actual == (sorted(value) if isinstance(value, list) else value), key
    assert realm["browserFlow"] == "accesshub-passkey-browser"
    assert ks._flow_shape(admin, "accesshub-passkey-browser") == APPROVED_FLOW_SHAPE

    actions = {a["alias"]: a for a in admin.get("/authentication/required-actions")}
    for alias in APPROVED_DISABLED_ACTIONS:
        assert (actions[alias]["enabled"], actions[alias]["defaultAction"]) == (False, False), alias
    passkey = actions["webauthn-register-passwordless"]
    assert passkey["enabled"] is True and passkey["config"] == {"max_auth_age": "300"}

    default = {r["name"] for r in admin.get(f"/roles-by-id/{realm['defaultRole']['id']}/composites")}
    assert "manage-account" not in default and "view-profile" in default

    clients = admin.get("/clients")
    assert not [c["clientId"] for c in clients if c.get("directAccessGrantsEnabled")]  # no password grant
    assert not [c["clientId"] for c in clients if c.get("authenticationFlowBindingOverrides")]  # no bypass


def test_the_dev_realm_login_page_offers_only_a_passkey() -> None:
    page = login_page("accesshub")

    assert page.status_code == 200
    assert {"authenticatorData", "clientDataJSON", "signature", "userHandle"} <= input_names(page)
    assert not {"username", "password"} & input_names(page)


def test_the_command_line_always_manages_the_passkey_only_settings(monkeypatch) -> None:
    seen: list[bool] = []
    monkeypatch.setattr(ks, "run_passkey_only", lambda api, plan: seen.append(plan.apply))

    assert ks.main([]) == 0  # plan mode against the dev realm: read-only

    assert seen == [False]


# ------------------------------------------------------------------ least privilege, proven live


@pytest.fixture(scope="module")
def service_token() -> str:
    settings = ks.load_settings()
    response = httpx.post(
        "http://localhost:8080/realms/accesshub/protocol/openid-connect/token",
        data={"grant_type": "client_credentials"},
        auth=(ks.BACKEND_CLIENT, settings["ACCESSHUB_KEYCLOAK_CLIENT_SECRET"]),
        timeout=10,
    )
    response.raise_for_status()
    return response.json()["access_token"]


def test_service_account_can_do_its_job(service_token) -> None:
    headers = {"Authorization": f"Bearer {service_token}"}
    base = "http://localhost:8080/admin/realms/accesshub"

    assert httpx.get(f"{base}/users", params={"max": 1}, headers=headers, timeout=10).status_code == 200
    assert (
        httpx.get(f"{base}/organizations", params={"max": 1}, headers=headers, timeout=10).status_code == 200
    )


def test_service_account_cannot_do_anything_else(master) -> None:
    """Rewritten in Phase 4.1 to a TEMPORARY realm: the write attempts used to be aimed at the development realm
    (all refused - but a broken permission would have changed it). The temporary realm's service account is set up
    by the same script, so it holds the same least-privilege roles; its own token attempts everything else."""
    before_real, now_real = _realms_that_must_not_change()
    with temporary_realm(master, passkey_only=True) as target:
        temp = _ids(target.api)
        response = httpx.post(
            f"http://localhost:8080/realms/{target.name}/protocol/openid-connect/token",
            data={"grant_type": "client_credentials"},
            auth=(ks.BACKEND_CLIENT, target.secret),
            timeout=10,
        )
        assert response.status_code == 200
        headers = {"Authorization": f"Bearer {response.json()['access_token']}"}
        base = f"http://localhost:8080/admin/realms/{target.name}"
        control = httpx.get(f"{base}/users", params={"max": 1}, headers=headers, timeout=10)
        assert control.status_code == 200  # what it IS allowed to do works
        fingerprint = full_fingerprint(target.api)
        realm_admin = target.api.get(f"/clients/{temp['management']}/roles/realm-admin")
        attempts = {
            "read realm signing keys": ("GET", f"{base}/keys", None),
            "change realm settings": ("PUT", base, {"displayName": "pwned"}),
            "list clients (and their secrets)": ("GET", f"{base}/clients", None),
            "create a client": ("POST", f"{base}/clients", {"clientId": "evil-client"}),
            "grant itself realm-admin": (
                "POST",
                f"{base}/users/{temp['account']}/role-mappings/clients/{temp['management']}",
                [realm_admin],
            ),
            "impersonate a user": ("POST", f"{base}/users/{temp['account']}/impersonation", None),
            "read authentication flows": ("GET", f"{base}/authentication/flows", None),
        }
        for name, (method, url, body) in attempts.items():
            refused = httpx.request(method, url, json=body, headers=headers, timeout=10)
            assert refused.status_code == 403, f"{name}: got {refused.status_code}"

        assert _effective_admin_roles(target.api, temp) == {"manage-users", "manage-organizations"}
        assert full_fingerprint(target.api) == fingerprint  # every attempt really failed
    assert now_real() == before_real, "the development or master realm was changed!"


@pytest.mark.anyio
async def test_real_service_account_token_is_rejected_by_the_api(service_token) -> None:
    # A genuine, correctly signed token from the RIGHT realm - but issued to the wrong client.
    settings = Settings()
    async with build_keycloak_http_client(settings) as client:
        validator = TokenValidator(
            jwks=JwksCache(lambda: fetch_jwks(client, settings.jwks_path)),
            issuer=settings.keycloak_issuer,
            audience=settings.api_audience,
            allowed_clients=settings.allowed_token_clients,
        )
        with pytest.raises(InvalidTokenError) as exc_info:
            await validator.validate(service_token)

    # The signature verified fine (proving real Keycloak keys work); a later check rejected it.
    assert exc_info.value.reason in {"wrong_audience", "missing_claim:aud", "client_not_allowed"}
