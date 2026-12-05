"""Platform-admin CLI against the TEST database and the live Keycloak (aht- resources, always cleaned up)."""

from __future__ import annotations

import pytest
from sqlalchemy import text

from app.cli.create_platform_admin import CliError, create_platform_admin
from app.core.config import Settings
from app.core.http import build_keycloak_http_client
from app.keycloak.admin import KeycloakAdminClient
from tests.support.keycloak_resources import email_for, new_name

pytestmark = [pytest.mark.integration, pytest.mark.anyio]


@pytest.fixture
async def keycloak():
    settings = Settings()
    async with build_keycloak_http_client(settings) as http:
        yield KeycloakAdminClient(
            http, realm=settings.keycloak_realm, client_id=settings.keycloak_client_id,
            client_secret=settings.keycloak_client_secret,
        )  # fmt: skip


async def test_creates_a_disabled_platform_admin_with_an_audit_event(
    test_database, keycloak, kc_resources, keycloak_admin_api, superuser_engine
) -> None:
    email = email_for(new_name())

    admin_id = await create_platform_admin(
        email=email, first_name="Ada", last_name="Ops", owner_url=test_database.owner_url, keycloak=keycloak
    )

    (user,) = keycloak_admin_api.get("/users", username=email, exact="true")
    kc_resources.track_user(user["id"])
    assert user["enabled"] is False
    assert keycloak_admin_api.get(f"/users/{user['id']}/credentials") == []
    with superuser_engine.connect() as su:
        row = su.execute(
            text("SELECT keycloak_user_id FROM accesshub.platform_admins WHERE id = :i"), {"i": admin_id}
        ).one()
        event = su.execute(
            text("SELECT company_id, action FROM accesshub.audit_events WHERE target_id = :i"),
            {"i": admin_id},
        ).one()
    assert str(row.keycloak_user_id) == user["id"]
    assert (event.company_id, event.action) == (None, "platform_admin.created")


async def test_refuses_an_email_that_already_has_an_account(
    test_database, keycloak, kc_resources, keycloak_admin_api, superuser_engine
) -> None:
    email = email_for(new_name())
    await create_platform_admin(
        email=email, first_name="A", last_name="B", owner_url=test_database.owner_url, keycloak=keycloak
    )
    (user,) = keycloak_admin_api.get("/users", username=email, exact="true")
    kc_resources.track_user(user["id"])
    with superuser_engine.connect() as su:
        before = su.execute(text("SELECT count(*) FROM accesshub.platform_admins")).scalar()

    with pytest.raises(CliError, match="already exists"):
        await create_platform_admin(
            email=email, first_name="C", last_name="D", owner_url=test_database.owner_url, keycloak=keycloak
        )

    with superuser_engine.connect() as su:
        assert su.execute(text("SELECT count(*) FROM accesshub.platform_admins")).scalar() == before


@pytest.mark.parametrize(("email", "first"), [("not-an-email", "A"), (" ", "A"), ("ok@example.com", " ")])
async def test_rejects_invalid_input_before_touching_anything(test_database, email, first) -> None:
    class Untouchable:
        async def create_user(self, **_):
            raise AssertionError("Keycloak must not be called")

    with pytest.raises(CliError):
        await create_platform_admin(
            email=email,
            first_name=first,
            last_name="B",
            owner_url=test_database.owner_url,
            keycloak=Untouchable(),
        )
