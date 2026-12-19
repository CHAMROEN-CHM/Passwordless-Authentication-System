"""The admin client against the LIVE Keycloak, using temporary aht- resources."""

from __future__ import annotations

import uuid

import pytest
from pydantic import SecretStr

from app.auth.tokens import OrganizationClaim, _parse_organization
from app.core.config import Settings
from app.core.http import build_keycloak_http_client
from app.keycloak.admin import KeycloakAdminClient, KeycloakConflict, KeycloakNotFound
from tests.integration.test_keycloak_auth_time import _authorize
from tests.integration.test_keycloak_passkey_only import PASSWORD, Browser, new_user, temporary_realm
from tests.support.keycloak_resources import ORG_ALIAS, USER_EMAIL, email_for, new_name, sweep

pytestmark = [pytest.mark.integration, pytest.mark.anyio]


@pytest.fixture
async def admin_client():
    settings = Settings()
    async with build_keycloak_http_client(settings) as http:
        yield KeycloakAdminClient(
            http,
            realm=settings.keycloak_realm,
            client_id=settings.keycloak_client_id,
            client_secret=settings.keycloak_client_secret,
        )


async def _org_and_member(admin_client, kc_resources) -> tuple[str, uuid.UUID, uuid.UUID]:
    alias = new_name()
    org_id = kc_resources.track_organization(
        await admin_client.create_organization(name=f"Test {alias}", alias=alias)
    )
    user_id = kc_resources.track_user(
        await admin_client.create_user(email=email_for(alias), first_name="Test", last_name="User")
    )
    await admin_client.add_organization_member(org_id, user_id)
    return alias, org_id, user_id


async def test_new_employee_identity_cannot_sign_in_yet(
    admin_client, kc_resources, keycloak_admin_api
) -> None:
    _, org_id, user_id = await _org_and_member(admin_client, kc_resources)

    user = keycloak_admin_api.get(f"/users/{user_id}")
    assert user["enabled"] is False  # Phase 3's invitation flow enables it
    assert user["emailVerified"] is False and user["requiredActions"] == []
    assert keycloak_admin_api.get(f"/users/{user_id}/credentials") == []  # no password, no passkey
    members = {m["id"] for m in keycloak_admin_api.get(f"/organizations/{org_id}/members")}
    assert str(user_id) in members


async def test_existing_email_is_rejected_and_the_existing_account_untouched(
    admin_client, kc_resources, keycloak_admin_api
) -> None:
    alias, _, user_id = await _org_and_member(admin_client, kc_resources)

    with pytest.raises(KeycloakConflict):
        await admin_client.create_user(email=email_for(alias), first_name="Mallory", last_name="Takeover")

    original = keycloak_admin_api.get(f"/users/{user_id}")
    assert (original["firstName"], original["lastName"]) == ("Test", "User")


async def test_names_status_and_sessions_can_be_managed(
    admin_client, kc_resources, keycloak_admin_api
) -> None:
    _, _, user_id = await _org_and_member(admin_client, kc_resources)

    await admin_client.update_user_names(user_id, first_name="Renamed", last_name="Person")
    await admin_client.set_user_enabled(user_id, True)
    await admin_client.set_user_enabled(user_id, False)
    await admin_client.logout_user(user_id)

    user = keycloak_admin_api.get(f"/users/{user_id}")
    assert (user["firstName"], user["lastName"], user["enabled"]) == ("Renamed", "Person", False)
    assert user["email"].endswith("@test.accesshub.invalid")  # email untouched by the name update


async def test_real_access_token_carries_exactly_one_organization_with_its_id(
    admin_client, kc_resources, keycloak_admin_api
) -> None:
    alias, org_id, user_id = await _org_and_member(admin_client, kc_resources)
    portal = next(c for c in keycloak_admin_api.get("/clients", clientId="accesshub-portal"))
    example = f"/clients/{portal['id']}/evaluate-scopes/generate-example-access-token"

    with_scope = keycloak_admin_api.get(example, scope="openid organization", userId=str(user_id))
    without_scope = keycloak_admin_api.get(example, scope="openid", userId=str(user_id))

    assert with_scope["organization"] == {alias: {"id": str(org_id)}}
    assert _parse_organization(with_scope["organization"]) == OrganizationClaim(alias=alias, id=org_id)
    assert "organization" not in without_scope  # clients MUST request the scope
    assert with_scope["sub"] == str(user_id) and with_scope["typ"] == "Bearer"
    assert with_scope["azp"] == "accesshub-portal"
    audience = with_scope["aud"] if isinstance(with_scope["aud"], list) else [with_scope["aud"]]
    assert "accesshub-api" in audience
    assert with_scope["iss"] == Settings().keycloak_issuer
    # Keycloak's real token lifetime must fit the API's policy, or every login would be refused.
    assert 0 < with_scope["exp"] - with_scope["iat"] <= Settings().access_token_max_lifetime_seconds


async def test_sweeper_removes_only_exact_test_names(admin_client, keycloak_admin_api) -> None:
    leftover = new_name()
    # Starts with aht- and uses the test domain, but is NOT an exact test name (the realm requires
    # e-mail-shaped usernames). The sweeper must leave it alone.
    lookalike = f"aht-real-person-{uuid.uuid4().hex[:6]}@test.accesshub.invalid"
    keycloak_admin_api.request(
        "POST",
        "/users",
        json={"username": email_for(leftover), "email": email_for(leftover), "enabled": False},
    )
    keycloak_admin_api.request(
        "POST", "/users", json={"username": lookalike, "email": lookalike, "enabled": False}
    )
    try:
        assert USER_EMAIL.fullmatch(email_for(leftover)) and not USER_EMAIL.fullmatch(lookalike)
        assert ORG_ALIAS.fullmatch(new_name())

        sweep(keycloak_admin_api)

        assert keycloak_admin_api.get("/users", username=email_for(leftover), exact="true") == []
        assert len(keycloak_admin_api.get("/users", username=lookalike, exact="true")) == 1  # left alone
    finally:
        for user in keycloak_admin_api.get("/users", username=lookalike, exact="true"):
            keycloak_admin_api.request("DELETE", f"/users/{user['id']}")


# ------------------------------------------------------------------ passkey set-up hand-over (step 3.3)

PORTAL_CALLBACK = "http://localhost:5173/auth/callback"


@pytest.fixture
def mailpit():
    from tests.support.mailpit import Mailpit

    client = Mailpit()
    yield client
    client.cleanup()  # only this test's recipients


async def _ready_for_setup(admin_client, kc_resources, mailpit):
    alias, org_id, user_id = await _org_and_member(admin_client, kc_resources)
    mailpit.watch(email_for(alias))
    await admin_client.set_user_state(
        user_id, enabled=True, email_verified=True, required_actions=("webauthn-register-passwordless",)
    )
    return alias, org_id, user_id


async def test_setup_email_is_a_10_minute_passkey_only_link_for_the_right_user_and_app(
    admin_client, kc_resources, keycloak_admin_api, mailpit
) -> None:
    from tests.support.keycloak_mail import link_claims, setup_link

    alias, _, user_id = await _ready_for_setup(admin_client, kc_resources, mailpit)

    await admin_client.send_passkey_setup_email(
        user_id, client_id="accesshub-portal", redirect_uri=PORTAL_CALLBACK, lifespan_seconds=600
    )

    (message,) = mailpit.messages_to(email_for(alias))
    link = setup_link(message["Text"])
    claims = link_claims(link)
    assert link.startswith("http://localhost:8080/realms/accesshub/login-actions/action-token?")
    assert claims["exp"] - claims["iat"] == 600  # Keycloak really issued a 10-minute link
    assert claims["typ"] == "execute-actions"
    assert claims["rqac"] == ["webauthn-register-passwordless"]  # passkey registration only
    assert (claims["azp"], claims["reduri"]) == ("accesshub-portal", PORTAL_CALLBACK)
    assert claims["sub"] == str(user_id)
    assert "/invite#" not in message["Text"]  # Keycloak's e-mail carries no AccessHub token

    user = keycloak_admin_api.get(f"/users/{user_id}")
    assert (user["enabled"], user["emailVerified"], user["requiredActions"]) == (
        True,
        True,
        ["webauthn-register-passwordless"],
    )
    assert keycloak_admin_api.get(f"/users/{user_id}/credentials") == []  # still no password
    mappings = keycloak_admin_api.get(f"/users/{user_id}/role-mappings")
    assert [r["name"] for r in mappings.get("realmMappings", [])] == ["default-roles-accesshub"]
    assert not mappings.get("clientMappings")  # the hand-over grants nothing


async def test_keycloak_refuses_to_send_the_setup_email_to_a_disabled_user(
    admin_client, kc_resources
) -> None:
    from app.keycloak.admin import KeycloakError

    _, _, user_id = await _org_and_member(admin_client, kc_resources)  # still disabled

    with pytest.raises(KeycloakError):
        await admin_client.send_passkey_setup_email(
            user_id, client_id="accesshub-portal", redirect_uri=PORTAL_CALLBACK, lifespan_seconds=600
        )


async def test_a_sent_link_stops_working_once_the_user_is_disabled_again(
    admin_client, kc_resources, mailpit
) -> None:
    """The basis of the hand-over's compensation: restoring 'disabled' makes an e-mailed link useless."""
    import httpx

    from tests.support.keycloak_mail import setup_link

    alias, _, user_id = await _ready_for_setup(admin_client, kc_resources, mailpit)
    await admin_client.send_passkey_setup_email(
        user_id, client_id="accesshub-portal", redirect_uri=PORTAL_CALLBACK, lifespan_seconds=600
    )
    link = setup_link(mailpit.messages_to(email_for(alias))[0]["Text"])

    async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=15) as browser:
        assert (await browser.get(link)).status_code == 200  # opening it does not use it up
        await admin_client.set_user_state(user_id, enabled=False, email_verified=False, required_actions=())
        assert (await browser.get(link)).status_code == 400


async def test_keycloak_enforces_the_link_lifespan(admin_client, kc_resources, mailpit) -> None:
    import httpx

    from tests.support.keycloak_mail import link_claims, setup_link

    alias, _, user_id = await _ready_for_setup(admin_client, kc_resources, mailpit)
    await admin_client.send_passkey_setup_email(
        user_id, client_id="accesshub-portal", redirect_uri=PORTAL_CALLBACK, lifespan_seconds=2
    )
    link = setup_link(mailpit.messages_to(email_for(alias))[0]["Text"])
    assert link_claims(link)["exp"] - link_claims(link)["iat"] == 2

    await anyio_sleep(3)

    async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=15) as browser:
        expired = await browser.get(link)
    assert expired.status_code == 400 and "Action expired" in expired.text


async def test_organization_membership_is_checked_live(admin_client, kc_resources) -> None:
    _, org_id, user_id = await _org_and_member(admin_client, kc_resources)

    assert await admin_client.is_organization_member(org_id, user_id) is True
    assert await admin_client.is_organization_member(org_id, uuid.uuid4()) is False
    assert await admin_client.credential_types(user_id) == []


async def anyio_sleep(seconds: float) -> None:
    import anyio

    await anyio.sleep(seconds)


async def test_passkey_inventory_reads_live_accounts_as_the_service_account(master) -> None:
    """Step 3.5, on a TEMPORARY realm: the real client, logged in as THAT realm's own service account (the
    same least-privilege roles as the API's), reads real accounts. A real passkey needs a WebAuthn
    ceremony with an authenticator - that live case belongs to step 3.8 (virtual authenticator)."""
    with temporary_realm(master, passkey_only=True) as realm:
        no_credentials = uuid.UUID(new_user(realm.api)["id"])
        with_password = uuid.UUID(new_user(realm.api, password=PASSWORD)["id"])
        async with build_keycloak_http_client(Settings()) as http:
            client = KeycloakAdminClient(
                http, realm=realm.name, client_id="accesshub-backend", client_secret=SecretStr(realm.secret)
            )
            empty = await client.passkey_inventory(no_credentials)
            password_only = await client.passkey_inventory(with_password)

    assert empty.passkeys == () and empty.other_credential_types == ()
    assert password_only.passkeys == () and password_only.other_credential_types == ("password",)


async def test_delete_credential_removes_only_the_named_users_credential(master) -> None:
    """Step 3.7, on a TEMPORARY realm, as that realm's own service account: Keycloak itself refuses to delete a
    credential through ANOTHER user's path (404), so a wrong user id can never remove someone else's credential.
    (A password stands in for a passkey here - only a WebAuthn ceremony can create a passkey; the live passkey case
    runs in tests/e2e.)"""
    with temporary_realm(master, passkey_only=True) as realm:
        owner = uuid.UUID(new_user(realm.api, password=PASSWORD)["id"])
        other = uuid.UUID(new_user(realm.api, password=PASSWORD)["id"])
        (owners,) = realm.api.get(f"/users/{owner}/credentials")
        (others,) = realm.api.get(f"/users/{other}/credentials")
        async with build_keycloak_http_client(Settings()) as http:
            client = KeycloakAdminClient(
                http, realm=realm.name, client_id="accesshub-backend", client_secret=SecretStr(realm.secret)
            )
            with pytest.raises(KeycloakNotFound):  # the owner's credential through the OTHER user's path
                await client.delete_credential(other, owners["id"])
            assert len(realm.api.get(f"/users/{owner}/credentials")) == 1  # untouched
            assert len(realm.api.get(f"/users/{other}/credentials")) == 1

            await client.delete_credential(owner, owners["id"])
            assert realm.api.get(f"/users/{owner}/credentials") == []
            assert [c["id"] for c in realm.api.get(f"/users/{other}/credentials")] == [others["id"]]
            with pytest.raises(KeycloakNotFound):  # already gone: a clean 404, nothing else
                await client.delete_credential(owner, owners["id"])


async def test_sessions_are_listed_and_ended_one_at_a_time_as_the_service_account(master) -> None:
    """R-M2 option B, on a TEMPORARY realm, as that realm's own service account (the API's least-privilege roles):
    * a real login's access-token `sid` IS the id `list_user_sessions` returns - the property the API relies on to
      keep the requesting device signed in while ending every other session;
    * `delete_session` ends exactly that one session: the user's other session and another user's session stay;
    * an already-ended session is a clean 404 (KeycloakNotFound), which the API treats as "already gone".
    (Password logins stand in for passkey logins: only a WebAuthn ceremony can create a passkey session.)"""
    with temporary_realm(master, passkey_only=False) as realm:
        owner = new_user(realm.api, password=PASSWORD)
        other = new_user(realm.api, password=PASSWORD)
        browsers = [Browser(), Browser(), Browser()]
        try:  # two devices for the owner, one for someone else: three separate Keycloak sessions
            laptop = _authorize(browsers[0], realm.name, password=(owner["username"], PASSWORD))
            phone = _authorize(browsers[1], realm.name, password=(owner["username"], PASSWORD))
            colleague = _authorize(browsers[2], realm.name, password=(other["username"], PASSWORD))
        finally:
            for browser in browsers:
                browser.close()
        assert laptop.get("sid") and phone.get("sid") and laptop["sid"] != phone["sid"]
        owner_id, other_id = uuid.UUID(owner["id"]), uuid.UUID(other["id"])

        async with build_keycloak_http_client(Settings()) as http:
            client = KeycloakAdminClient(
                http, realm=realm.name, client_id="accesshub-backend", client_secret=SecretStr(realm.secret)
            )
            assert sorted(await client.list_user_sessions(owner_id)) == sorted([laptop["sid"], phone["sid"]])
            assert await client.list_user_sessions(other_id) == [colleague["sid"]]

            await client.delete_session(phone["sid"])
            assert await client.list_user_sessions(owner_id) == [laptop["sid"]]  # the other device stays
            assert await client.list_user_sessions(other_id) == [colleague["sid"]]  # someone else: untouched
            with pytest.raises(KeycloakNotFound):  # already gone: a clean 404, nothing else
                await client.delete_session(phone["sid"])

            await client.logout_user(owner_id)  # the fail-safe path (no sid): every session ends
            assert await client.list_user_sessions(owner_id) == []
            assert await client.list_user_sessions(other_id) == [colleague["sid"]]
