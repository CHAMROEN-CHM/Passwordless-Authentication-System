"""Phase 5 (decisions D1, D5): the REAL admin client maps `hr-app:user` on a LIVE Keycloak, as the API's own
service account with only its two roles (`manage-users`, `manage-organizations`), in a TEMPORARY realm.

Covered here: grant, verify (Keycloak's own example HR token), remove, repeat; a Finance client id configured by
mistake never grants - or removes - Finance access; unknown or unsuitable client ids are refused; the service
account's roles never change. Password sign-ins stand in for passkey sign-ins where an SSO session is needed
(only a WebAuthn ceremony can create a passkey session; the browser suites do that). Nothing here touches the
permanent `accesshub` or `master` realms (cross-realm refusal was measured by the Phase 5.0 probe).
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterator
from types import SimpleNamespace

import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.core.http import build_keycloak_http_client
from app.keycloak.admin import (
    HR_APP_CLIENT_MISMATCH,
    HR_APP_ROLE_NOT_FOUND,
    HrAppSetupError,
    KeycloakAdminClient,
)
from tests.integration.test_keycloak_auth_time import _authorize
from tests.integration.test_keycloak_passkey_only import PASSWORD, Browser, ks, new_user, temporary_realm

pytestmark = [pytest.mark.integration, pytest.mark.anyio]

APPROVED_SERVICE_ACCOUNT_ROLES = ["manage-organizations", "manage-users"]


class RedactedSecrets(dict):
    def __repr__(self) -> str:
        return "<redacted>"


@pytest.fixture(scope="module")
def world(master) -> Iterator[SimpleNamespace]:
    """ONE temporary realm with the demo HR and Finance clients (random secrets, in memory only)."""
    with temporary_realm(master, passkey_only=False) as realm:
        app_secrets = RedactedSecrets({c: secrets.token_urlsafe(32) for c in ("hr-app", "finance-app")})
        ks.run(realm.api, ks.Plan(apply=True), realm.secret, passkey_only=False, app_secrets=app_secrets)
        ids = {name: uuid.UUID(ks.find_client(realm.api, name)["id"]) for name in
               ("hr-app", "finance-app", "realm-management", "accesshub-portal", "accesshub-backend")}  # fmt: skip
        yield SimpleNamespace(realm=realm, api=realm.api, ids=ids)


def client_for(world, http, hr_client: uuid.UUID) -> KeycloakAdminClient:
    return KeycloakAdminClient(
        http,
        realm=world.realm.name,
        client_id="accesshub-backend",
        client_secret=SecretStr(world.realm.secret),
        hr_app_client_uuid=hr_client,
    )


def mapped_roles(world, user_id: uuid.UUID, client: str) -> list[str]:
    """The admin's view (bootstrap admin of the temporary realm) - independent of the client under test."""
    return sorted(
        r["name"] for r in world.api.get(f"/users/{user_id}/role-mappings/clients/{world.ids[client]}")
    )


def example_token_roles(world, user_id: uuid.UUID, client: str) -> dict:
    token = world.api.get(
        f"/clients/{world.ids[client]}/evaluate-scopes/generate-example-access-token",
        scope="openid",
        userId=str(user_id),
    )
    return {app: v.get("roles") for app, v in (token.get("resource_access") or {}).items()}


def signed_in_user(world) -> uuid.UUID:
    """A user with one real SSO session (password sign-in through the portal client)."""
    user = new_user(world.api, password=PASSWORD)
    browser = Browser()
    try:
        _authorize(browser, world.realm.name, password=(user["username"], PASSWORD))
    finally:
        browser.close()
    return uuid.UUID(user["id"])


async def test_hr_access_is_granted_verified_and_removed_as_the_service_account(world) -> None:
    user_id = uuid.UUID(new_user(world.api)["id"])
    async with build_keycloak_http_client(Settings()) as http:
        client = client_for(world, http, world.ids["hr-app"])

        assert await client.add_hr_app_role(user_id) is True
        assert await client.has_hr_app_role(user_id) is True
        assert mapped_roles(world, user_id, "hr-app") == ["user"]
        tokens = example_token_roles(world, user_id, "hr-app")
        assert tokens.get("hr-app") == ["user"]  # what the HR application checks
        assert "finance-app" not in tokens  # HR access is not Finance access
        assert await client.add_hr_app_role(user_id) is False  # repeating changes nothing

        assert await client.remove_hr_app_role(user_id) is True
        assert await client.has_hr_app_role(user_id) is False
        assert mapped_roles(world, user_id, "hr-app") == []
        assert "hr-app" not in example_token_roles(world, user_id, "hr-app")
        assert await client.remove_hr_app_role(user_id) is False  # a repeated revoke is harmless


async def test_a_finance_client_id_by_mistake_never_grants_finance_access(world) -> None:
    user_id = signed_in_user(world)
    async with build_keycloak_http_client(Settings()) as http:
        misconfigured = client_for(world, http, world.ids["finance-app"])
        correct = client_for(world, http, world.ids["hr-app"])
        assert len(await correct.list_user_sessions(user_id)) == 1

        with pytest.raises(HrAppSetupError) as refused:
            await misconfigured.add_hr_app_role(user_id)

        assert refused.value.reason == HR_APP_CLIENT_MISMATCH
        assert mapped_roles(world, user_id, "finance-app") == []  # undone at once
        assert mapped_roles(world, user_id, "hr-app") == []
        assert await correct.list_user_sessions(user_id) == []  # and her sessions ended


async def test_a_misconfiguration_never_touches_real_finance_access(world) -> None:
    user_id = uuid.UUID(new_user(world.api)["id"])
    finance_user_role = world.api.get(f"/clients/{world.ids['finance-app']}/roles/user")
    world.api.request(
        "POST", f"/users/{user_id}/role-mappings/clients/{world.ids['finance-app']}", json=[finance_user_role]
    )
    async with build_keycloak_http_client(Settings()) as http:
        misconfigured = client_for(world, http, world.ids["finance-app"])

        for method in (misconfigured.add_hr_app_role, misconfigured.remove_hr_app_role):
            with pytest.raises(HrAppSetupError) as refused:
                await method(user_id)
            assert refused.value.reason == HR_APP_CLIENT_MISMATCH

    assert mapped_roles(world, user_id, "finance-app") == ["user"]  # still exactly as an admin set it


@pytest.mark.parametrize("configured", ["finance-app", "unknown", "accesshub-portal"])
async def test_a_wrong_id_set_after_the_grant_never_reports_her_real_hr_access_as_gone(
    world, configured
) -> None:
    """Independent review (2026-12-07): she was given HR access with the right id; then the setting is changed to a
    wrong one. Removing (revoke, offboarding, IT reset) must be refused - never "nothing to remove" while her real
    `hr-app` role stays."""
    user_id = uuid.UUID(new_user(world.api)["id"])
    wrong_id = uuid.uuid4() if configured == "unknown" else world.ids[configured]
    async with build_keycloak_http_client(Settings()) as http:
        assert await client_for(world, http, world.ids["hr-app"]).add_hr_app_role(user_id) is True
        misconfigured = client_for(world, http, wrong_id)

        for method in (misconfigured.remove_hr_app_role, misconfigured.has_hr_app_role):
            with pytest.raises(HrAppSetupError) as refused:
                await method(user_id)
            assert refused.value.reason == HR_APP_CLIENT_MISMATCH

    assert mapped_roles(world, user_id, "hr-app") == ["user"]  # untouched: the refusal changed nothing
    assert mapped_roles(world, user_id, "finance-app") == []


@pytest.mark.parametrize("configured", ["unknown", "realm-management", "accesshub-portal"])
async def test_unknown_or_unsuitable_client_ids_are_refused_and_nothing_is_mapped(world, configured) -> None:
    user_id = uuid.UUID(new_user(world.api)["id"])
    client_id = uuid.uuid4() if configured == "unknown" else world.ids[configured]
    async with build_keycloak_http_client(Settings()) as http:
        with pytest.raises(HrAppSetupError) as refused:
            await client_for(world, http, client_id).add_hr_app_role(user_id)

    assert refused.value.reason == HR_APP_ROLE_NOT_FOUND
    everything = world.api.get(f"/users/{user_id}/role-mappings")
    assert not everything.get("clientMappings")  # no client role at all - certainly no admin role


async def test_the_service_account_keeps_exactly_its_two_roles(world) -> None:
    service_account = world.api.get(f"/clients/{world.ids['accesshub-backend']}/service-account-user")
    roles = world.api.get(
        f"/users/{service_account['id']}/role-mappings/clients/{world.ids['realm-management']}"
    )
    assert sorted(r["name"] for r in roles) == APPROVED_SERVICE_ACCOUNT_ROLES  # D5: no widening
