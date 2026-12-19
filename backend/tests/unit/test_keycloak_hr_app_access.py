"""Phase 5 (decisions D1, D5): the real Keycloak admin client's HR-access methods against a scripted Keycloak.

What must hold, whatever Keycloak answers:
* only `hr-app:user` is ever mapped - the client's INTERNAL id comes from the configuration, and its NAME must be
  `hr-app` (Finance also has a role `user`);
* nothing is changed when the client or the role cannot be verified;
* a grant that lands in another client is undone at once and her sessions end;
* removal never touches a client that is not `hr-app`, and repeating it is harmless.
Live behaviour (a real temporary realm): tests/integration/test_keycloak_hr_app_access.py.
"""

from __future__ import annotations

import json
import uuid

import httpx
import pytest
from pydantic import SecretStr

from app.keycloak.admin import (
    HR_APP_CLIENT_MISMATCH,
    HR_APP_CLIENT_MISMATCH_NOT_UNDONE,
    HR_APP_NOT_CONFIGURED,
    HR_APP_ROLE_INVALID,
    HR_APP_ROLE_NOT_FOUND,
    HrAppSetupError,
    KeycloakAdminClient,
    KeycloakError,
    KeycloakUnavailable,
)
from tests.support.tokens import FakeClock
from tests.unit.test_keycloak_admin_client import REALM, SECRET, USERS, FakeKeycloak

pytestmark = pytest.mark.anyio

HR_CLIENT = uuid.UUID("11111111-1111-4111-8111-111111111111")
FINANCE_CLIENT = uuid.UUID("22222222-2222-4222-8222-222222222222")
HR_ROLE_ID = "33333333-3333-4333-8333-333333333333"
FINANCE_ROLE_ID = "44444444-4444-4444-8444-444444444444"
USER = uuid.UUID("55555555-5555-4555-8555-555555555555")

MAPPINGS = f"{USERS}/{USER}/role-mappings"


def role(role_id: str = HR_ROLE_ID, client: uuid.UUID = HR_CLIENT, **overrides) -> dict:
    """A role as Keycloak lists it (brief representation)."""
    return {
        "id": role_id,
        "name": "user",
        "description": "Access to the application",
        "composite": False,
        "clientRole": True,
        "containerId": str(client),
        **overrides,
    }


def mapped(
    client_name: str | None = None, client: uuid.UUID = HR_CLIENT, roles: list | None = None
) -> httpx.Response:
    """GET /users/{id}/role-mappings: realm roles, plus her client roles keyed by client NAME."""
    body: dict = {"realmMappings": [{"id": str(uuid.uuid4()), "name": "default-roles-accesshub"}]}
    if client_name is not None:
        body["clientMappings"] = {
            client_name: {
                "id": str(client),
                "client": client_name,
                "mappings": roles if roles is not None else [role(client=client)],
            }
        }
    return httpx.Response(200, json=body)


def unmapped() -> httpx.Response:
    return mapped(None)


@pytest.fixture
def keycloak() -> FakeKeycloak:
    return FakeKeycloak()


async def make_client(keycloak, hr_client: uuid.UUID | None = HR_CLIENT):
    http = httpx.AsyncClient(base_url="http://keycloak:8080", transport=httpx.MockTransport(keycloak))
    return http, KeycloakAdminClient(
        http,
        realm=REALM,
        client_id="accesshub-backend",
        client_secret=SecretStr(SECRET),
        hr_app_client_uuid=hr_client,
        clock=FakeClock(),
    )


@pytest.fixture
async def client(keycloak):
    http, admin = await make_client(keycloak)
    async with http:
        yield admin


@pytest.fixture
async def finance_configured(keycloak):
    """Misconfiguration: the FINANCE client's id where the HR client's belongs."""
    http, admin = await make_client(keycloak, FINANCE_CLIENT)
    async with http:
        yield admin


def calls(keycloak) -> list[tuple[str, str]]:
    return [(r.method, r.url.path) for r in keycloak.requests]


def body_of(request: httpx.Request):
    return json.loads(request.content)


# ------------------------------------------------------------------ configuration


async def test_not_configured_refuses_before_any_request(keycloak) -> None:
    http, admin = await make_client(keycloak, None)
    async with http:
        assert admin.hr_app_configured is False
        for method in (admin.add_hr_app_role, admin.remove_hr_app_role, admin.has_hr_app_role):
            with pytest.raises(HrAppSetupError) as refused:
                await method(USER)
            assert refused.value.reason == HR_APP_NOT_CONFIGURED

    assert keycloak.requests == [] and keycloak.token_requests == 0


async def test_configured_client(client) -> None:
    assert client.hr_app_configured is True


# ------------------------------------------------------------------ granting


async def test_grant_maps_exactly_the_verified_hr_role(client, keycloak) -> None:
    keycloak.on("GET", MAPPINGS, unmapped(), mapped("hr-app"))
    keycloak.on("GET", f"{MAPPINGS}/clients/{HR_CLIENT}/available", httpx.Response(200, json=[role()]))
    keycloak.on("POST", f"{MAPPINGS}/clients/{HR_CLIENT}", httpx.Response(204))

    assert await client.add_hr_app_role(USER) is True

    assert calls(keycloak) == [
        ("GET", MAPPINGS),
        ("GET", f"{MAPPINGS}/clients/{HR_CLIENT}/available"),
        ("POST", f"{MAPPINGS}/clients/{HR_CLIENT}"),
        ("GET", MAPPINGS),  # verified AFTER the grant: the configured id is the client named hr-app
    ]
    posted = body_of(keycloak.requests[2])
    assert posted == [{"id": HR_ROLE_ID, "name": "user", "clientRole": True, "containerId": str(HR_CLIENT)}]


async def test_grant_when_she_already_has_it_changes_nothing(client, keycloak) -> None:
    keycloak.on("GET", MAPPINGS, mapped("hr-app"))

    assert await client.add_hr_app_role(USER) is False
    assert calls(keycloak) == [("GET", MAPPINGS)]


async def test_a_finance_id_by_mistake_is_undone_at_once_and_her_sessions_end(
    finance_configured, keycloak
) -> None:
    finance_role = role(FINANCE_ROLE_ID, FINANCE_CLIENT)
    keycloak.on("GET", MAPPINGS, unmapped(), mapped("finance-app", FINANCE_CLIENT, [finance_role]))
    keycloak.on(
        "GET", f"{MAPPINGS}/clients/{FINANCE_CLIENT}/available", httpx.Response(200, json=[finance_role])
    )
    keycloak.on("POST", f"{MAPPINGS}/clients/{FINANCE_CLIENT}", httpx.Response(204))
    keycloak.on("DELETE", f"{MAPPINGS}/clients/{FINANCE_CLIENT}", httpx.Response(204))
    keycloak.on("POST", f"{USERS}/{USER}/logout", httpx.Response(204))

    with pytest.raises(HrAppSetupError) as refused:
        await finance_configured.add_hr_app_role(USER)

    assert refused.value.reason == HR_APP_CLIENT_MISMATCH
    assert calls(keycloak)[-2:] == [
        ("DELETE", f"{MAPPINGS}/clients/{FINANCE_CLIENT}"),  # exactly what was added ...
        ("POST", f"{USERS}/{USER}/logout"),  # ... and every session ends
    ]
    assert body_of(keycloak.requests[-2]) == body_of(keycloak.requests[2])


async def test_a_finance_id_is_recognised_before_any_change_when_she_uses_finance(
    finance_configured, keycloak
) -> None:
    keycloak.on(
        "GET", MAPPINGS, mapped("finance-app", FINANCE_CLIENT, [role(FINANCE_ROLE_ID, FINANCE_CLIENT)])
    )

    for method in (finance_configured.add_hr_app_role, finance_configured.remove_hr_app_role):
        with pytest.raises(HrAppSetupError) as refused:
            await method(USER)
        assert refused.value.reason == HR_APP_CLIENT_MISMATCH

    assert {m for m, _ in calls(keycloak)} == {"GET"}  # her real Finance access was never touched


async def test_a_wrong_mapping_that_cannot_be_undone_is_reported_as_such(
    finance_configured, keycloak
) -> None:
    finance_role = role(FINANCE_ROLE_ID, FINANCE_CLIENT)
    keycloak.on("GET", MAPPINGS, unmapped(), mapped("finance-app", FINANCE_CLIENT, [finance_role]))
    keycloak.on(
        "GET", f"{MAPPINGS}/clients/{FINANCE_CLIENT}/available", httpx.Response(200, json=[finance_role])
    )
    keycloak.on("POST", f"{MAPPINGS}/clients/{FINANCE_CLIENT}", httpx.Response(204))
    keycloak.on("DELETE", f"{MAPPINGS}/clients/{FINANCE_CLIENT}", httpx.Response(503))

    with pytest.raises(HrAppSetupError) as refused:
        await finance_configured.add_hr_app_role(USER)

    assert refused.value.reason == HR_APP_CLIENT_MISMATCH_NOT_UNDONE


@pytest.mark.parametrize(
    "available",
    [
        httpx.Response(200, json=[]),  # the client has no role `user`
        httpx.Response(200, json=[role(name="admin")]),
        httpx.Response(404),  # no such client in this realm
    ],
)
async def test_no_hr_role_to_map_means_nothing_is_mapped(client, keycloak, available) -> None:
    keycloak.on("GET", MAPPINGS, unmapped())
    keycloak.on("GET", f"{MAPPINGS}/clients/{HR_CLIENT}/available", available)

    with pytest.raises(HrAppSetupError) as refused:
        await client.add_hr_app_role(USER)

    assert refused.value.reason == HR_APP_ROLE_NOT_FOUND
    assert "POST" not in {m for m, _ in calls(keycloak)}


@pytest.mark.parametrize(
    "listed",
    [
        role(client=FINANCE_CLIENT),  # belongs to another client
        role(clientRole=False),  # a realm role
        role(role_id="not-a-uuid"),
        role(role_id="../../roles"),
    ],
)
async def test_a_role_that_does_not_belong_to_the_configured_client_is_never_mapped(
    client, keycloak, listed
) -> None:
    keycloak.on("GET", MAPPINGS, unmapped())
    keycloak.on("GET", f"{MAPPINGS}/clients/{HR_CLIENT}/available", httpx.Response(200, json=[listed]))

    with pytest.raises(HrAppSetupError) as refused:
        await client.add_hr_app_role(USER)

    assert refused.value.reason == HR_APP_ROLE_INVALID
    assert "POST" not in {m for m, _ in calls(keycloak)}


async def test_an_outage_after_the_grant_was_sent_takes_it_away_again(client, keycloak) -> None:
    keycloak.on("GET", MAPPINGS, unmapped(), httpx.Response(503))
    keycloak.on("GET", f"{MAPPINGS}/clients/{HR_CLIENT}/available", httpx.Response(200, json=[role()]))
    keycloak.on("POST", f"{MAPPINGS}/clients/{HR_CLIENT}", httpx.Response(204))
    keycloak.on("DELETE", f"{MAPPINGS}/clients/{HR_CLIENT}", httpx.Response(204))

    with pytest.raises(KeycloakUnavailable):
        await client.add_hr_app_role(USER)

    assert calls(keycloak)[-1] == ("DELETE", f"{MAPPINGS}/clients/{HR_CLIENT}")  # fewer rights, never more


async def test_a_grant_that_did_not_take_effect_is_an_error(client, keycloak) -> None:
    keycloak.on("GET", MAPPINGS, unmapped(), unmapped())
    keycloak.on("GET", f"{MAPPINGS}/clients/{HR_CLIENT}/available", httpx.Response(200, json=[role()]))
    keycloak.on("POST", f"{MAPPINGS}/clients/{HR_CLIENT}", httpx.Response(204))
    keycloak.on("DELETE", f"{MAPPINGS}/clients/{HR_CLIENT}", httpx.Response(204))

    with pytest.raises(KeycloakError) as failed:
        await client.add_hr_app_role(USER)

    assert not isinstance(failed.value, HrAppSetupError)  # an unexpected answer: 503 to the caller, not 409


@pytest.mark.parametrize(
    "body",
    [
        "nope",
        [],
        {"clientMappings": "x"},
        {"clientMappings": {"hr-app": {"id": str(HR_CLIENT), "client": "hr-app", "mappings": "x"}}},
    ],
)
async def test_unexpected_role_mapping_documents_are_refused(client, keycloak, body) -> None:
    keycloak.on("GET", MAPPINGS, httpx.Response(200, json=body))

    with pytest.raises(KeycloakError):
        await client.add_hr_app_role(USER)
    assert "POST" not in {m for m, _ in calls(keycloak)}


async def test_the_name_must_match_both_the_key_and_the_client_field(client, keycloak) -> None:
    forged = {
        "clientMappings": {"hr-app": {"id": str(HR_CLIENT), "client": "finance-app", "mappings": [role()]}}
    }
    keycloak.on("GET", MAPPINGS, httpx.Response(200, json=forged))

    with pytest.raises(HrAppSetupError) as refused:
        await client.has_hr_app_role(USER)
    assert refused.value.reason == HR_APP_CLIENT_MISMATCH


def holding(*entries: tuple[str, str, uuid.UUID]) -> httpx.Response:
    """GET /users/{id}/role-mappings with several client entries: (key, `client` field, internal id)."""
    return httpx.Response(
        200,
        json={
            "clientMappings": {
                key: {"id": str(client), "client": name, "mappings": [role(client=client)]}
                for key, name, client in entries
            }
        },
    )


@pytest.mark.parametrize("configured", [FINANCE_CLIENT, uuid.UUID("66666666-6666-4666-8666-666666666666")])
@pytest.mark.parametrize(
    "her_mappings",
    [
        pytest.param(lambda: holding(("hr-app", "hr-app", HR_CLIENT)), id="real-hr-role"),
        pytest.param(  # the `client` field names hr-app even if the key does not
            lambda: holding(("x", "hr-app", HR_CLIENT)), id="named-in-client-field"
        ),
        pytest.param(  # the real HR role listed before another client's
            lambda: holding(("hr-app", "hr-app", HR_CLIENT), ("finance-app", "finance-app", FINANCE_CLIENT)),
            id="hr-and-finance",
        ),
    ],
)
async def test_a_wrong_configured_id_while_she_holds_the_real_hr_role_is_refused_before_any_change(
    keycloak, configured, her_mappings
) -> None:
    """Independent review (2026-12-07): with a wrong id configured (Finance's, or one that names no client) and
    the REAL `hr-app` role still hers, revoke / offboarding / IT reset must not answer "nothing to remove" while
    her HR access stays in Keycloak. The client named `hr-app` under another id proves the setting is wrong."""
    keycloak.on("GET", MAPPINGS, *[her_mappings() for _ in range(3)])
    http, admin = await make_client(keycloak, configured)
    async with http:
        for method in (admin.remove_hr_app_role, admin.has_hr_app_role, admin.add_hr_app_role):
            with pytest.raises(HrAppSetupError) as refused:
                await method(USER)
            assert refused.value.reason == HR_APP_CLIENT_MISMATCH

    assert calls(keycloak) == [("GET", MAPPINGS)] * 3  # read only: nothing mapped, nothing removed


async def test_other_clients_she_uses_do_not_disturb_the_check(client, keycloak) -> None:
    """Roles in clients that are neither the configured one nor named `hr-app` are simply skipped."""
    keycloak.on(
        "GET",
        MAPPINGS,
        holding(("finance-app", "finance-app", FINANCE_CLIENT)),
        holding(("finance-app", "finance-app", FINANCE_CLIENT), ("hr-app", "hr-app", HR_CLIENT)),
    )

    assert [await client.has_hr_app_role(USER) for _ in range(2)] == [False, True]


# ------------------------------------------------------------------ removing and checking


async def test_remove_takes_exactly_the_hr_role_away_and_checks_it_is_gone(client, keycloak) -> None:
    keycloak.on("GET", MAPPINGS, mapped("hr-app"), unmapped())
    keycloak.on("DELETE", f"{MAPPINGS}/clients/{HR_CLIENT}", httpx.Response(204))

    assert await client.remove_hr_app_role(USER) is True

    assert calls(keycloak) == [
        ("GET", MAPPINGS),
        ("DELETE", f"{MAPPINGS}/clients/{HR_CLIENT}"),
        ("GET", MAPPINGS),
    ]
    assert body_of(keycloak.requests[1]) == [
        {"id": HR_ROLE_ID, "name": "user", "clientRole": True, "containerId": str(HR_CLIENT)}
    ]


async def test_remove_when_already_gone_is_harmless(client, keycloak) -> None:
    keycloak.on("GET", MAPPINGS, unmapped())

    assert await client.remove_hr_app_role(USER) is False
    assert calls(keycloak) == [("GET", MAPPINGS)]


async def test_remove_keeps_her_other_roles_in_the_hr_client_out_of_it(client, keycloak) -> None:
    other = role(role_id=str(uuid.uuid4()), name="viewer")
    keycloak.on("GET", MAPPINGS, mapped("hr-app", roles=[other, role()]), mapped("hr-app", roles=[other]))
    keycloak.on("DELETE", f"{MAPPINGS}/clients/{HR_CLIENT}", httpx.Response(204))

    assert await client.remove_hr_app_role(USER) is True
    assert [r["name"] for r in body_of(keycloak.requests[1])] == ["user"]  # only `user` is unmapped


async def test_a_role_still_there_after_removal_is_an_error(client, keycloak) -> None:
    keycloak.on("GET", MAPPINGS, mapped("hr-app"), mapped("hr-app"))
    keycloak.on("DELETE", f"{MAPPINGS}/clients/{HR_CLIENT}", httpx.Response(204))

    with pytest.raises(KeycloakError):
        await client.remove_hr_app_role(USER)


async def test_has_hr_app_role(client, keycloak) -> None:
    keycloak.on("GET", MAPPINGS, mapped("hr-app"), unmapped(), mapped("hr-app", roles=[]))

    assert [await client.has_hr_app_role(USER) for _ in range(3)] == [True, False, False]


async def test_no_secret_ever_appears_in_an_error(finance_configured, keycloak) -> None:
    keycloak.on(
        "GET", MAPPINGS, mapped("finance-app", FINANCE_CLIENT, [role(FINANCE_ROLE_ID, FINANCE_CLIENT)])
    )

    with pytest.raises(HrAppSetupError) as refused:
        await finance_configured.add_hr_app_role(USER)

    text = str(refused.value) + repr(refused.value)
    assert SECRET not in text and "token-" not in text
