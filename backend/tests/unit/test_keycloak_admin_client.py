"""Keycloak admin client behaviour with a scripted fake Keycloak (httpx.MockTransport)."""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable

import anyio
import httpx
import pytest
from pydantic import SecretStr

from app.keycloak.admin import (
    KeycloakAdminClient,
    KeycloakConflict,
    KeycloakError,
    KeycloakNotFound,
    KeycloakUnavailable,
)
from tests.support.tokens import FakeClock

pytestmark = pytest.mark.anyio

REALM = "accesshub"
SECRET = "unit-test-client-secret-value"
USERS = f"/admin/realms/{REALM}/users"


class FakeKeycloak:
    """Answers the token endpoint itself; other requests follow a per-(method, path) script."""

    def __init__(self) -> None:
        self.token_requests = 0
        self.requests: list[httpx.Request] = []
        self.script: dict[tuple[str, str], list[httpx.Response | Exception | Callable]] = {}

    def on(self, method: str, path: str, *answers) -> None:
        self.script[(method, path)] = list(answers)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/protocol/openid-connect/token"):
            self.token_requests += 1
            return httpx.Response(
                200, json={"access_token": f"token-{self.token_requests}", "expires_in": 300}
            )
        self.requests.append(request)
        answers = self.script[(request.method, request.url.path)]
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer


def created(collection: str, new_id: uuid.UUID, realm: str = REALM) -> httpx.Response:
    return httpx.Response(
        201, headers={"Location": f"http://keycloak:8080/admin/realms/{realm}/{collection}/{new_id}"}
    )


@pytest.fixture
def keycloak() -> FakeKeycloak:
    return FakeKeycloak()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
async def client(keycloak, clock):
    async with httpx.AsyncClient(
        base_url="http://keycloak:8080", transport=httpx.MockTransport(keycloak)
    ) as http:
        yield KeycloakAdminClient(
            http, realm=REALM, client_id="accesshub-backend", client_secret=SecretStr(SECRET), clock=clock
        )


async def test_new_users_are_disabled_and_have_no_credentials(client, keycloak) -> None:
    new_id = uuid.uuid4()
    keycloak.on("POST", USERS, created("users", new_id))

    assert await client.create_user(email="a@acme.test", first_name="A", last_name="B") == new_id

    body = json.loads(keycloak.requests[0].content)
    assert body["enabled"] is False and body["emailVerified"] is False
    assert body["credentials"] == [] and body["requiredActions"] == []


async def test_service_token_is_cached_and_refreshed_before_expiry(client, keycloak, clock) -> None:
    keycloak.on("POST", f"{USERS}/{uuid.UUID(int=1)}/logout", httpx.Response(204))
    for _ in range(3):
        await client.logout_user(uuid.UUID(int=1))
    assert keycloak.token_requests == 1

    clock.advance(280)  # less than 30 s before the 300 s expiry
    await client.logout_user(uuid.UUID(int=1))
    assert keycloak.token_requests == 2


async def test_concurrent_calls_share_one_token_request(client, keycloak) -> None:
    keycloak.on("POST", f"{USERS}/{uuid.UUID(int=1)}/logout", httpx.Response(204))
    async with anyio.create_task_group() as group:
        for _ in range(10):
            group.start_soon(client.logout_user, uuid.UUID(int=1))
    assert keycloak.token_requests == 1


async def test_rejected_token_is_refreshed_once_and_the_call_retried(client, keycloak) -> None:
    keycloak.on("POST", f"{USERS}/{uuid.UUID(int=1)}/logout", httpx.Response(401), httpx.Response(204))

    await client.logout_user(uuid.UUID(int=1))

    assert keycloak.token_requests == 2
    assert [r.headers["authorization"] for r in keycloak.requests] == ["Bearer token-1", "Bearer token-2"]


async def test_connection_failure_is_retried_because_nothing_reached_keycloak(client, keycloak) -> None:
    new_id = uuid.uuid4()
    keycloak.on("POST", USERS, httpx.ConnectError("refused"), created("users", new_id))

    assert await client.create_user(email="a@acme.test", first_name="A", last_name="B") == new_id


async def test_timed_out_create_is_not_retried_because_it_may_have_run(client, keycloak) -> None:
    keycloak.on("POST", USERS, httpx.ReadTimeout("slow"), created("users", uuid.uuid4()))

    with pytest.raises(KeycloakUnavailable):
        await client.create_user(email="a@acme.test", first_name="A", last_name="B")
    assert len(keycloak.requests) == 1  # a second POST could create a duplicate user


async def test_timed_out_read_is_retried(client, keycloak) -> None:
    user = uuid.uuid4()
    keycloak.on(
        "GET",
        f"{USERS}/{user}",
        httpx.ReadTimeout("slow"),
        httpx.Response(200, json={"id": str(user), "enabled": True}),
    )
    keycloak.on("PUT", f"{USERS}/{user}", httpx.Response(204))

    await client.set_user_enabled(user, False)

    sent = json.loads(keycloak.requests[-1].content)
    assert sent["enabled"] is False and sent["id"] == str(user)


@pytest.mark.parametrize(
    ("status", "error"),
    [(409, KeycloakConflict), (500, KeycloakUnavailable), (503, KeycloakUnavailable), (403, KeycloakError)],
)
async def test_error_statuses_become_specific_exceptions(client, keycloak, status, error) -> None:
    keycloak.on("POST", USERS, httpx.Response(status))
    with pytest.raises(error):
        await client.create_user(email="taken@acme.test", first_name="A", last_name="B")


@pytest.mark.parametrize(
    "location",
    [
        f"http://keycloak:8080/admin/realms/master/users/{uuid.uuid4()}",  # another realm
        f"http://keycloak:8080/admin/realms/{REALM}/groups/{uuid.uuid4()}",  # another collection
        f"http://keycloak:8080/admin/realms/{REALM}/users/not-a-uuid",
        f"http://keycloak:8080/admin/realms/{REALM}/users/{str(uuid.uuid4()).upper()}",
        "",
    ],
)
async def test_unexpected_location_header_is_rejected(client, keycloak, location) -> None:
    keycloak.on("POST", USERS, httpx.Response(201, headers={"Location": location} if location else {}))
    with pytest.raises(KeycloakError):
        await client.create_user(email="a@acme.test", first_name="A", last_name="B")


async def test_secret_and_tokens_never_appear_in_logs(client, keycloak, caplog) -> None:
    keycloak.on("POST", USERS, created("users", uuid.uuid4()))
    with caplog.at_level(logging.DEBUG):
        await client.create_user(email="a@acme.test", first_name="A", last_name="B")

    assert SECRET not in caplog.text and "token-1" not in caplog.text
    assert "Keycloak admin POST /users -> 201" in caplog.text


async def test_failed_service_login_is_reported_as_unavailable(clock) -> None:
    def keycloak(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    async with httpx.AsyncClient(
        base_url="http://keycloak:8080", transport=httpx.MockTransport(keycloak)
    ) as http:
        client = KeycloakAdminClient(
            http, realm=REALM, client_id="x", client_secret=SecretStr(SECRET), clock=clock
        )
        with pytest.raises(KeycloakUnavailable):
            await client.logout_user(uuid.uuid4())


# ------------------------------------------------------------------ passkey set-up hand-over (step 3.3)


async def test_setup_email_requests_only_the_passkey_action_with_the_given_lifespan(client, keycloak) -> None:
    user = uuid.uuid4()
    keycloak.on("PUT", f"{USERS}/{user}/execute-actions-email", httpx.Response(204))

    await client.send_passkey_setup_email(
        user,
        client_id="accesshub-portal",
        redirect_uri="http://localhost:5173/auth/callback",
        lifespan_seconds=600,
    )

    (request,) = keycloak.requests
    assert json.loads(request.content) == ["webauthn-register-passwordless"]  # never a password action
    assert dict(request.url.params) == {
        "lifespan": "600",  # the realm default for admin links is 12 hours: always pass it
        "client_id": "accesshub-portal",
        "redirect_uri": "http://localhost:5173/auth/callback",
    }


async def test_a_timed_out_setup_email_is_not_sent_twice(client, keycloak) -> None:
    user = uuid.uuid4()
    keycloak.on(
        "PUT", f"{USERS}/{user}/execute-actions-email", httpx.ReadTimeout("slow"), httpx.Response(204)
    )

    with pytest.raises(KeycloakUnavailable):
        await client.send_passkey_setup_email(
            user, client_id="c", redirect_uri="http://x/cb", lifespan_seconds=600
        )
    assert len(keycloak.requests) == 1  # the first attempt may already have sent the e-mail


async def test_user_state_is_read_and_a_different_user_in_the_answer_is_refused(client, keycloak) -> None:
    user, other = uuid.uuid4(), uuid.uuid4()
    keycloak.on(
        "GET",
        f"{USERS}/{user}",
        httpx.Response(
            200,
            json={"id": str(user), "email": "a@acme.test", "enabled": False, "emailVerified": False,
                  "requiredActions": []},
        ),
        httpx.Response(200, json={"id": str(other), "email": "x@evil.test"}),
    )  # fmt: skip

    first = await client.get_user(user)
    assert (first.email, first.enabled, first.email_verified, first.required_actions) == (
        "a@acme.test",
        False,
        False,
        (),
    )
    with pytest.raises(KeycloakError, match="different user"):
        await client.get_user(user)


async def test_setting_user_state_keeps_the_rest_of_the_user_unchanged(client, keycloak) -> None:
    user = uuid.uuid4()
    keycloak.on(
        "GET",
        f"{USERS}/{user}",
        httpx.Response(200, json={"id": str(user), "email": "a@acme.test", "firstName": "A"}),
    )
    keycloak.on("PUT", f"{USERS}/{user}", httpx.Response(204))

    await client.set_user_state(
        user, enabled=True, email_verified=True, required_actions=("webauthn-register-passwordless",)
    )

    body = json.loads(keycloak.requests[-1].content)
    assert body == {
        "id": str(user),
        "email": "a@acme.test",
        "firstName": "A",
        "enabled": True,
        "emailVerified": True,
        "requiredActions": ["webauthn-register-passwordless"],
    }


async def test_organization_membership_and_credential_types(client, keycloak) -> None:
    org, member, stranger = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    keycloak.on(
        "GET", f"/admin/realms/{REALM}/organizations/{org}/members/{member}", httpx.Response(200, json={})
    )
    keycloak.on("GET", f"/admin/realms/{REALM}/organizations/{org}/members/{stranger}", httpx.Response(404))
    keycloak.on(
        "GET",
        f"{USERS}/{member}/credentials",
        httpx.Response(200, json=[{"type": "webauthn-passwordless", "credentialData": "{...}", "id": "c1"}]),
    )

    assert await client.is_organization_member(org, member) is True
    assert await client.is_organization_member(org, stranger) is False
    assert await client.credential_types(member) == ["webauthn-passwordless"]


# ------------------------------------------------------------------ activation's credential read (step 3.5)


async def test_passkey_inventory_keeps_only_public_metadata_from_one_answer(client, keycloak) -> None:
    user = uuid.uuid4()
    keycloak.on(
        "GET",
        f"{USERS}/{user}/credentials",
        httpx.Response(
            200,
            json=[
                {
                    "id": "c1",
                    "type": "webauthn-passwordless",
                    "userLabel": "Work laptop",
                    "createdDate": 1_763_900_000_000,
                    "credentialData": '{"credentialId":"...","credentialPublicKey":"pQECAyYgASFY..."}',
                },
                {"id": "c2", "type": "webauthn-passwordless"},
                {"id": "p1", "type": "password", "credentialData": "{...}"},
            ],
        ),
    )

    inventory = await client.passkey_inventory(user)

    assert [(p.id, p.label) for p in inventory.passkeys] == [("c1", "Work laptop"), ("c2", None)]
    assert inventory.passkeys[0].created_at.timestamp() == 1_763_900_000  # Keycloak sends milliseconds
    assert inventory.passkeys[1].created_at is None
    assert inventory.other_credential_types == ("password",)
    assert "PublicKey" not in repr(inventory) and "credentialData" not in repr(inventory)
    assert len(keycloak.requests) == 1  # ONE answer decides both "has a passkey" and "has nothing else"


async def test_passkey_inventory_of_a_user_without_credentials_is_empty(client, keycloak) -> None:
    user = uuid.uuid4()
    keycloak.on("GET", f"{USERS}/{user}/credentials", httpx.Response(200, json=[]))

    inventory = await client.passkey_inventory(user)

    assert inventory.passkeys == () and inventory.other_credential_types == ()


@pytest.mark.parametrize("bad_id", [None, "", 42, "x" * 256])
async def test_passkey_inventory_refuses_an_unusable_credential_id(client, keycloak, bad_id) -> None:
    user = uuid.uuid4()
    keycloak.on(
        "GET",
        f"{USERS}/{user}/credentials",
        httpx.Response(200, json=[{"id": bad_id, "type": "webauthn-passwordless"}]),
    )

    with pytest.raises(KeycloakError):
        await client.passkey_inventory(user)


async def test_passkey_inventory_outage_is_reported_as_unavailable(client, keycloak) -> None:
    user = uuid.uuid4()
    keycloak.on("GET", f"{USERS}/{user}/credentials", httpx.Response(503))

    with pytest.raises(KeycloakUnavailable):
        await client.passkey_inventory(user)


# ------------------------------------------------------------------ sessions (final review R-M2)

SESSIONS = f"/admin/realms/{REALM}/sessions"


async def test_list_user_sessions_returns_only_the_ids_of_that_users_sessions(client, keycloak) -> None:
    user = uuid.uuid4()
    keycloak.on(
        "GET",
        f"{USERS}/{user}/sessions",
        httpx.Response(
            200,
            json=[
                {"id": "a1b2c3d4-0000-4000-8000-000000000001", "userId": str(user), "ipAddress": "10.0.0.1"},
                {"id": "a1b2c3d4-0000-4000-8000-000000000002", "userId": str(user), "clients": {"x": "y"}},
            ],
        ),
    )

    sessions = await client.list_user_sessions(user)

    assert sessions == ["a1b2c3d4-0000-4000-8000-000000000001", "a1b2c3d4-0000-4000-8000-000000000002"]


async def test_list_user_sessions_refuses_an_answer_about_another_user(client, keycloak) -> None:
    user = uuid.uuid4()
    keycloak.on(
        "GET",
        f"{USERS}/{user}/sessions",
        httpx.Response(200, json=[{"id": "s-1", "userId": str(uuid.uuid4())}]),
    )

    with pytest.raises(KeycloakError):
        await client.list_user_sessions(user)


@pytest.mark.parametrize("bad_id", [None, "", 42, "..", "../users", "a/b", "a?b", "x" * 256])
async def test_list_user_sessions_refuses_an_unusable_session_id(client, keycloak, bad_id) -> None:
    user = uuid.uuid4()
    keycloak.on("GET", f"{USERS}/{user}/sessions", httpx.Response(200, json=[{"id": bad_id, "userId": str(user)}]))

    with pytest.raises(KeycloakError):
        await client.list_user_sessions(user)


@pytest.mark.parametrize("body", [{}, "nope", None])
async def test_list_user_sessions_refuses_an_unexpected_document(client, keycloak, body) -> None:
    user = uuid.uuid4()
    keycloak.on("GET", f"{USERS}/{user}/sessions", httpx.Response(200, json=body))

    with pytest.raises(KeycloakError):
        await client.list_user_sessions(user)


async def test_delete_session_ends_exactly_one_session(client, keycloak) -> None:
    session_id = "a1b2c3d4-0000-4000-8000-000000000001"
    keycloak.on("DELETE", f"{SESSIONS}/{session_id}", httpx.Response(204))

    await client.delete_session(session_id)

    (request,) = keycloak.requests
    assert (request.method, request.url.path) == ("DELETE", f"{SESSIONS}/{session_id}")


@pytest.mark.parametrize("bad_id", ["", "..", ".", "../users", "a/b", "a?b", "a#b", "x" * 256])
async def test_delete_session_refuses_an_unusable_id_before_any_request(client, keycloak, bad_id) -> None:
    with pytest.raises(KeycloakError):
        await client.delete_session(bad_id)

    assert keycloak.requests == [] and keycloak.token_requests == 0


async def test_delete_session_of_an_unknown_session_is_not_found(client, keycloak) -> None:
    keycloak.on("DELETE", f"{SESSIONS}/gone", httpx.Response(404))

    with pytest.raises(KeycloakNotFound):
        await client.delete_session("gone")
